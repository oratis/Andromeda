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
/// scheme port with `default_port`, as the proxy does, so `evaluate` takes a
/// harness request that names none as an https fetch, on port 443,
/// throughout: coverage, step 9b, the offered grant and the confirm keys.
/// - `github.com` (listed as `github.com:443`, covered by the envelope's
///   `github.com:443`) is allowed, as the proxy allows `github.com:443`;
/// - `api.github.com` (listed, not in the envelope) asks, and its offered
///   grant names port 443, not every port; the approval subject keeps the
///   request as sent (port null), and approving it allows the call;
/// - an unlisted host is still `no_grant`;
/// - an explicit other port is matched by no `:443` entry, in policy or at
///   the proxy;
/// - only the harness's own request is read so: an operator's port-less
///   request is offered a grant for every port, as before.
#[test]
fn a_port_less_request_is_checked_on_https_port() {
    use andromeda_core::PostureKind;
    use andromeda_policy::{EgressDecision, decide_egress, harness_egress_hosts};
    let f = fixture();
    let list = harness_egress_hosts(&f.rules, PostureKind::Disposable, &[]);
    assert!(list.contains(&"github.com:443".to_owned()), "{list:?}");

    let v = f.one(net("github.com", None));
    assert_eq!((v.effect, codes(&v)), (Effect::Allow, vec![]), "{v:?}");
    assert!(matches!(
        decide_egress(&f.rules, Some(&list), "github.com", 443),
        EgressDecision::Allow { .. }
    ));

    let v = f.one(net("api.github.com", None));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Ask, vec!["grant_required"]),
        "{v:?}"
    );
    let (subject, digest) = v.approval.unwrap();
    assert_eq!(
        serde_json::to_value(&subject.offered_grants).unwrap(),
        json!([{"type":"network","host":{"match":"exact","host":"api.github.com"},"port":443}])
    );
    assert_eq!(
        serde_json::to_value(&subject.actions).unwrap(),
        json!([{"kind":"network_request","host":"api.github.com","port":null}])
    );
    let mut approved = fixture();
    approved.approval = Some(ApprovalFacts {
        id: OTHER.parse().unwrap(),
        digest,
        status: ApprovalStatus::Approved,
    });
    assert_eq!(
        approved.one(net("api.github.com", None)).effect,
        Effect::Allow
    );

    let v = f.one(net("example.com", None));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Deny, vec!["no_grant"]),
        "{v:?}"
    );
    assert!(v.approval.is_none(), "{v:?}");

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

    let mut f = fixture();
    f.principal = Principal::Operator;
    f.env.issued_to = Principal::Operator;
    let (subject, _) = f.one(net("example.com", None)).approval.unwrap();
    assert_eq!(
        serde_json::to_value(&subject.offered_grants).unwrap(),
        json!([{"type":"network","host":{"match":"exact","host":"example.com"},"port":null}])
    );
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

/// The factory rules with the interactive disposable template asking to
/// confirm `@egress`: the generation's `[[egress]]` entries are then off
/// LISA's own list on a disposable posture (T06 §4.9.3). `extra` is more
/// generation text (with its `schema = 1`).
fn rules_with_disposable_egress_confirmed(extra: &str) -> andromeda_policy::RuleSet {
    use andromeda_policy::{PathVars, RuleSet, RuleSource};
    let templates = include_str!("../builtin/defaults/40-templates.toml");
    let edited = templates.replacen(
        "posture = \"disposable\"\nmode = \"auto\"\n",
        "posture = \"disposable\"\nmode = \"auto\"\negress_confirmation = \"once_per_session\"\n",
        1,
    );
    assert_ne!(edited, templates);
    let vars = PathVars {
        andromeda_home: "/vol".into(),
        workspace: "/workspace".into(),
        lisa_home: "/vol/lisa".into(),
        aliases: vec![("/vol/workspace".into(), "/workspace".into())],
    };
    let sources = [
        ("10", include_str!("../builtin/defaults/10-egress.toml")),
        ("20", include_str!("../builtin/defaults/20-packages.toml")),
        ("30", include_str!("../builtin/defaults/30-exec.toml")),
        ("40", edited.as_str()),
        ("50", include_str!("../builtin/defaults/50-confirm.toml")),
        ("60", extra),
    ]
    .map(|(name, text)| RuleSource { name, text });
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

/// `no_grant`'s message names what would help (#492 review M1), and puts
/// it before the host, so the gate's 300-character cut never takes it off:
/// - not in the generation's `[[egress]]`: an approved change adding it;
/// - a personal posture: LISA's own connections reach only the harness
///   manifests' hosts there, so `[[egress]]` does not help (no change
///   advice);
/// - in `[[egress]]` with an entry that asks for a confirmation: set it to
///   `never`;
/// - in `[[egress]]` while a template of this posture asks to confirm
///   `@egress`: that template's `egress_confirmation`.
#[test]
fn no_grant_says_what_would_help() {
    let message = |v: &andromeda_policy::Verdict| {
        assert_eq!(
            (v.effect, codes(v)),
            (Effect::Deny, vec!["no_grant"]),
            "{v:?}"
        );
        v.reasons[0].message.clone()
    };
    let not_listed = message(&fixture().one(net("example.com", Some(443))));
    assert!(
        not_listed.starts_with("allow the host in the generation's egress with an approved change (andromeda change propose)"),
        "{not_listed}"
    );
    assert!(not_listed.ends_with("host example.com"), "{not_listed}");

    let personal = message(
        &fixture()
            .with_posture(posture_json("personal", "enforced", &[]))
            .one(net("github.com", Some(443))),
    );
    assert!(
        personal.starts_with("on a personal posture LISA's own connections reach only the hosts the generation's harness manifests declare"),
        "{personal}"
    );
    assert!(!personal.contains("change propose"), "{personal}");

    let mut confirmed = fixture();
    confirmed.rules = rules_with(
        "schema = 1\negress = [{ id = \"asks\", hosts = [\"example.net\"], ports = [443], confirmation = \"once_per_session\" }]\n",
    );
    let entry = message(&confirmed.one(net("example.net", Some(443))));
    assert!(
        entry
            .starts_with("the generation's [[egress]] entry for this host asks for a confirmation"),
        "{entry}"
    );
    assert!(entry.contains("confirmation to never"), "{entry}");

    let mut template = fixture();
    template.rules = rules_with_disposable_egress_confirmed("schema = 1\n");
    let asks = message(&template.one(net("github.com", Some(443))));
    assert!(
        asks.starts_with("a session template of this posture asks to confirm @egress"),
        "{asks}"
    );
    assert!(asks.contains("egress_confirmation never"), "{asks}");

    // A host over 200 characters: the advice is still within the first
    // 300 the gate keeps (`gate::denied`).
    let long = [
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "example.com".to_owned(),
    ]
    .join(".");
    assert!(long.len() > 190);
    // Each case with the long host itself in it, so each message is the
    // one that case gives (its first words), and its advice is kept.
    let entry_asks = format!(
        "schema = 1\negress = [{{ id = \"asks\", hosts = [\"{long}\"], ports = [443], confirmation = \"once_per_session\" }}]\n"
    );
    let listed = format!(
        "schema = 1\negress = [{{ id = \"listed\", hosts = [\"{long}\"], ports = [443], confirmation = \"never\" }}]\n"
    );
    let with_rules = |rules: andromeda_policy::RuleSet| {
        let mut f = fixture();
        f.rules = rules;
        f
    };
    for (case, first, advice) in [
        (
            fixture(),
            "allow the host in the generation's egress",
            "andromeda change propose",
        ),
        (
            fixture().with_posture(posture_json("personal", "enforced", &[])),
            "on a personal posture LISA's own connections",
            "manifests declare",
        ),
        (
            with_rules(rules_with(&entry_asks)),
            "the generation's [[egress]] entry for this host asks for a confirmation",
            "confirmation to never",
        ),
        (
            with_rules(rules_with_disposable_egress_confirmed(&listed)),
            "a session template of this posture asks to confirm @egress",
            "egress_confirmation never",
        ),
    ] {
        let m = message(&case.one(net(&long, Some(443))));
        assert!(m.starts_with(first), "{m}");
        let kept: String = m.chars().take(300).collect();
        assert!(kept.contains(advice), "{m}");
    }
}

/// A request that names no port is never a way around a deny rule (the
/// coordinator's check on #492): deny rules see the port as sent, and a
/// request naming none "may reach a listed port", so a deny on `host:443`
/// refuses it and a deny without ports refuses every port. The gate's
/// translation of an https URL names 443 (andromeda-cli's
/// `a_port_less_url_to_a_denied_host_names_443`), which the same rule
/// refuses, and the proxy decides the connection on 443 the same way. Both
/// hosts are on LISA's list and covered by the envelope, so only the deny
/// decides.
#[test]
fn a_port_less_request_never_escapes_a_deny_rule() {
    let text = "schema = 1\negress = [{ id = \"listed\", hosts = [\"evil.example\", \"evil2.example\", \"evil3.example\"], confirmation = \"never\" }]\n[[deny_host]]\nid = \"evil_tls\"\nhosts = [\"evil.example\"]\nports = [443]\n[[deny_host]]\nid = \"evil_any\"\nhosts = [\"evil2.example\"]\n[[deny_host]]\nid = \"evil_alt\"\nhosts = [\"evil3.example\"]\nports = [8443]\n";
    let mut f = fixture();
    f.rules = rules_with(text);
    for (n, host) in [
        (97, "evil.example"),
        (98, "evil2.example"),
        (99, "evil3.example"),
    ] {
        f.env.grants.push(grant(
            n,
            json!({"type":"network","host":{"match":"exact","host":host},"port":null}),
        ));
    }
    for (host, port, rule) in [
        // Straight to /authorize, naming no port.
        ("evil.example", None, "evil_tls"),
        // As the gate translates `https://evil.example/…`.
        ("evil.example", Some(443), "evil_tls"),
        ("evil2.example", None, "evil_any"),
        ("evil2.example", Some(443), "evil_any"),
        ("evil2.example", Some(8443), "evil_any"),
    ] {
        let v = f.one(net(host, port));
        assert_eq!(
            (v.effect, codes(&v).first().copied()),
            (Effect::Deny, Some("deny_rule")),
            "{host} {port:?}: {v:?}"
        );
        assert!(v.reasons[0].message.contains(rule), "{v:?}");
    }
    // The :443 rule is that port's alone.
    let v = f.one(net("evil.example", Some(8443)));
    assert!(!codes(&v).contains(&"deny_rule"), "{v:?}");
    // Deny rules see the port as sent, not the 443 a port-less request is
    // otherwise evaluated on: a deny on `evil3.example:8443` refuses a
    // request that names no port (it may reach 8443), and not one that
    // names 443.
    let v = f.one(net("evil3.example", None));
    assert_eq!(
        (v.effect, codes(&v).first().copied()),
        (Effect::Deny, Some("deny_rule")),
        "{v:?}"
    );
    assert!(v.reasons[0].message.contains("evil_alt"), "{v:?}");
    let v = f.one(net("evil3.example", Some(443)));
    assert!(!codes(&v).contains(&"deny_rule"), "{v:?}");
    // The proxy decides the connection, always on an explicit port, by the
    // same rules.
    let rules = rules_with(text);
    for (host, port) in [
        ("evil.example", 443),
        ("evil2.example", 443),
        ("evil2.example", 8443),
    ] {
        assert!(
            matches!(
                andromeda_policy::decide_egress(&rules, None, host, port),
                andromeda_policy::EgressDecision::Deny { .. }
            ),
            "{host}:{port}"
        );
    }
}
