//! T02-6: egress, package and model-call rules of T02 §4.11, and the gateway fast path.
#![allow(clippy::needless_pass_by_value)] // JSON fixtures read better by value

mod common;

use andromeda_core::{Effect, Grant, NetworkNeed, PermissionMode, Principal, ProviderId};
use andromeda_policy::evaluate_model_call;
use common::*;
use serde_json::{Value, json};

fn without_network(mut f: Fixture) -> Fixture {
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Network { .. }));
    f
}

fn with(mut f: Fixture, grant: Grant) -> Fixture {
    f.env.grants.push(grant);
    f
}

fn sourced(mut g: Grant, source: Value) -> Grant {
    g.source = serde_json::from_value(source).unwrap();
    g
}

fn confirmation(mut g: Grant, policy: &str) -> Grant {
    g.confirmation = serde_json::from_value(json!(policy)).unwrap();
    g
}

#[test]
fn hosts_are_normalized_and_malformed_ones_are_invalid() {
    let f = fixture();
    for host in ["github.com", "GitHub.COM", "github.com."] {
        assert_eq!(f.one(net(host, Some(443))).effect, Effect::Allow, "{host}");
    }
    for host in [
        "gïthub.com",
        "github.com:443",
        "github.com/path",
        "",
        "127.1",
        "2130706433",
        "0x7f000001",
    ] {
        let v = f.one(net(host, Some(443)));
        assert_eq!(
            (v.risk, codes(&v)),
            (None, vec!["invalid_action"]),
            "{host}"
        );
    }
}

/// Generation text putting the hosts below on LISA's own list, on any port,
/// so what decides them here is the envelope's grants (release item 56).
const LISTED: &str = "schema = 1\negress = [{ id = \"listed\", hosts = [\"github.com\", \"example.org\", \".example.org\", \"badexample.org\"], confirmation = \"never\" }]\n";

#[test]
fn exact_suffix_and_port_entries_match_as_specified() {
    let f = Fixture {
        rules: rules_with(LISTED),
        ..fixture()
    };
    // Exact entries never cover subdomains; a port-limited entry needs that
    // port. A harness request naming none is an https fetch, on 443 (#492
    // review), so the envelope's `github.com:443` covers it.
    assert_eq!(f.one(net("github.com", None)).effect, Effect::Allow);
    for (host, port) in [("api.github.com", Some(443)), ("github.com", Some(80))] {
        assert_eq!(
            codes(&f.one(net(host, port))),
            ["grant_required"],
            "{host} {port:?}"
        );
    }
    let f = with(
        without_network(Fixture {
            rules: rules_with(LISTED),
            ..fixture()
        }),
        grant(
            80,
            json!({"type":"network","host":{"match":"suffix","suffix":".example.org"},"port":null}),
        ),
    );
    for port in [None, Some(80), Some(8443)] {
        assert_eq!(f.one(net("a.b.example.org", port)).effect, Effect::Allow);
    }
    // A suffix never covers the bare domain.
    assert_eq!(codes(&f.one(net("example.org", None))), ["grant_required"]);
    assert_eq!(
        codes(&f.one(net("badexample.org", None))),
        ["grant_required"]
    );
}

#[test]
fn deny_wins_and_unlisted_hosts_are_refused_in_every_session() {
    let f = with(
        fixture(),
        grant(
            81,
            json!({"type":"network","host":{"match":"exact","host":"metadata.google.internal"},"port":null}),
        ),
    );
    assert_eq!(
        codes(&f.one(net("metadata.google.internal", Some(80)))),
        ["deny_rule"]
    );
    // Model providers are not on the allowlist: model traffic only uses the
    // gateway. LISA's list does not hold the host either, so an approval
    // could never let it connect, and none is offered (release item 56).
    let v = f.one(net("api.anthropic.com", Some(443)));
    assert_eq!((v.effect, codes(&v)), (Effect::Deny, vec!["no_grant"]));
    assert!(v.approval.is_none(), "{v:?}");
    assert!(
        v.reasons[0].message.contains("andromeda change propose"),
        "{v:?}"
    );
    let mut f = f;
    f.env.origin = serde_json::from_value(json!({"origin":"channel","name":"room"})).unwrap();
    assert_eq!(
        codes(&f.one(net("api.anthropic.com", Some(443)))),
        ["no_grant"]
    );
}

#[test]
fn execution_network_needs_follow_the_exec_grant_and_posture() {
    let f = fixture();
    let run = |f: &Fixture, network: &str| {
        let mut e = exec("cargo", &["fetch"], "/workspace");
        e["network"] = json!(network);
        f.one(e)
    };
    // No network grant is needed below allowlist; the factory exec grant stops at allowlist.
    for network in ["none", "gateway_only", "allowlist"] {
        let v = run(&f, network);
        assert_eq!(v.effect, Effect::Allow, "{network}");
        assert_eq!(
            v.constraints.unwrap().network,
            serde_json::from_value::<NetworkNeed>(json!(network)).unwrap()
        );
    }
    assert_eq!(codes(&run(&f, "full")), ["grant_required"]);
    let full = sourced(
        grant(
            82,
            json!({"type":"exec","programs":"any","cwd_roots":["/workspace"],"network":"full"}),
        ),
        json!({"from":"operator"}),
    );
    let f = with(fixture(), full.clone());
    assert_eq!(
        run(&f, "full").constraints.unwrap().network,
        NetworkNeed::Full
    );
    // The personal posture caps execution network at allowlist.
    let mut f = with(fixture(), full).with_posture(posture_json("personal", "enforced", &[]));
    f.executor
        .features
        .insert(andromeda_core::SandboxFeature::PersonalDataHidden);
    assert_eq!(
        run(&f, "full").constraints.unwrap().network,
        NetworkNeed::Allowlist
    );
}

fn package(op: &str, names: &[&str]) -> Value {
    json!({"kind":"package_change","manager":"apt","operation":op,"packages":names})
}

fn package_grant(n: u32, names: &[&str], ops: &[&str], policy: &str) -> Grant {
    confirmation(
        grant(
            n,
            json!({"type":"package","manager":"apt","names":names,"operations":ops}),
        ),
        policy,
    )
}

#[test]
fn package_changes_need_every_name_and_the_operation_covered() {
    let mut f = fixture();
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Package { .. }));
    let f = with(
        f,
        package_grant(90, &["git", "jq"], &["install", "upgrade"], "always"),
    );
    let v = f.one(package("install", &["git", "jq"]));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Ask, vec!["needs_confirmation"])
    );
    // One uncovered name means the whole change is uncovered.
    let v = f.one(package("install", &["git", "curl"]));
    assert_eq!(codes(&v), ["grant_required"]);
    assert_eq!(
        serde_json::to_value(&v.approval.unwrap().0.offered_grants).unwrap(),
        json!([{"type":"package","manager":"apt","names":["git","curl"],"operations":["install"]}])
    );
    // Removal is uncovered here and is also always confirmed (Ring 0).
    assert_eq!(
        codes(&f.one(package("remove", &["git"]))),
        ["grant_required", "needs_confirmation"]
    );
    let npm =
        json!({"kind":"package_change","manager":"npm","operation":"install","packages":["git"]});
    assert_eq!(codes(&f.one(npm)), ["grant_required"]);
}

#[test]
fn removal_always_asks_and_other_managers_need_an_operator_grant() {
    let mut f = fixture();
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Package { .. }));
    let f = with(
        f,
        package_grant(91, &["*"], &["install", "remove"], "never"),
    );
    let v = f.one(package("install", &["anything", "else"]));
    assert_eq!(v.effect, Effect::Allow);
    assert_eq!(v.charges.len(), 2, "session and grant, uses + 1 each");
    assert!(v.charges.iter().all(|c| c.usage.uses == 1));
    // Ring 0 confirms every removal whatever the grant says.
    let v = f.one(package("remove", &["anything"]));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Ask, vec!["needs_confirmation"])
    );

    let other =
        json!({"kind":"package_change","manager":"other","operation":"install","packages":["x"]});
    let generation = grant(
        92,
        json!({"type":"package","manager":"other","names":["x"],"operations":["install"]}),
    );
    let f = with(fixture(), generation.clone());
    assert_eq!(codes(&f.one(other.clone())), ["grant_required"]);
    let f = with(fixture(), sourced(generation, json!({"from":"operator"})));
    assert_eq!(f.one(other).effect, Effect::Allow);
}

fn model(provider: &str, model: &str) -> Value {
    json!({"kind":"model_call","provider":provider,"model":model,"purpose":"chat"})
}

#[test]
fn model_calls_are_preapproved_inside_grants_and_never_ask() {
    let f = fixture();
    let v = f.one(model("anthropic", "claude-sonnet"));
    assert_eq!(v.effect, Effect::Allow);
    assert!(
        v.charges
            .iter()
            .all(|c| c.usage.requests == 1 && c.usage.uses == 1)
    );
    // Uncovered model calls are denied, even where other actions would ask.
    for (provider, name) in [
        ("anthropic", "gpt-4"),
        ("openai", "claude-x"),
        ("anthropic", "claudex"),
    ] {
        assert_eq!(
            codes(&f.one(model(provider, name))),
            ["no_grant"],
            "{provider} {name}"
        );
    }
    // Neither the permission mode nor confirmation can turn one into a question.
    let mut f = fixture();
    for mode in [PermissionMode::ReadOnly, PermissionMode::AskMutating] {
        f.env.mode = mode;
        assert_eq!(f.one(model("anthropic", "claude-x")).effect, Effect::Allow);
    }
    let f = with(
        without_models(fixture()),
        confirmation(
            grant(
                93,
                json!({"type":"model","provider":"anthropic","models":["*"]}),
            ),
            "always",
        ),
    );
    let v = f.one(model("anthropic", "claude-x"));
    assert_eq!((v.effect, codes(&v)), (Effect::Deny, vec!["no_grant"]));
}

fn without_models(mut f: Fixture) -> Fixture {
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Model { .. }));
    f
}

#[test]
fn model_budgets_are_checked_before_and_charged_after() {
    let mut f = fixture();
    f.session_usage.requests = 10;
    assert_eq!(
        codes(&f.one(model("anthropic", "claude-x"))),
        ["budget_exhausted"]
    );
    let mut f = fixture();
    f.env.budget.tokens_in = Some(1000);
    f.session_usage.tokens_in = 1000;
    let v = f.one(model("anthropic", "claude-x"));
    assert!(v.reasons[0].message.contains("tokens_in"), "{v:?}");
    // Token counters do not affect other actions.
    assert_eq!(f.one(read("/workspace/a")).effect, Effect::Allow);
}

/// P7 over a grid: the gateway fast path equals the full evaluation.
#[test]
fn the_model_call_fast_path_equals_the_full_evaluation() {
    let mut compared = 0;
    for stopped in [false, true] {
        for gateway in [true, false] {
            for principal in [Principal::Harness, Principal::Operator] {
                for requests in [0, 10] {
                    for policy in ["never", "always"] {
                        for (provider, name) in [
                            ("anthropic", "claude-x"),
                            ("anthropic", "gpt"),
                            ("openai", "gpt"),
                            ("anthropic", ""),
                        ] {
                            let mut f = with(
                                without_models(fixture()),
                                confirmation(
                                    grant(
                                        94,
                                        json!({"type":"model","provider":"anthropic","models":["claude-*"]}),
                                    ),
                                    policy,
                                ),
                            );
                            f.stopped = stopped;
                            f.brokers.gateway = gateway;
                            f.principal = principal;
                            f.session_usage.requests = requests;
                            let full = f.one(model(provider, name));
                            let id: ProviderId = provider.parse().unwrap();
                            let fast = evaluate_model_call(&f.rules, &f.env, &id, name, &f.ctx());
                            assert_eq!(
                                fast, full,
                                "{stopped} {gateway} {principal:?} {requests} {policy} {provider}/{name}"
                            );
                            assert_eq!(fast.approval, None);
                            compared += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(compared, 128);
}

#[test]
fn taint_never_reaches_model_calls() {
    let mut f = fixture();
    f.taint
        .record(
            serde_json::from_value(
                json!({"kind":"web","reference":"https://x","call":null,"at":now()}),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(f.one(model("anthropic", "claude-x")).effect, Effect::Allow);
}

/// T02 §9 item 9 (with T02-11): rules that would deny every model call
/// without asking anyone are refused when compiled: a confirmation rule on
/// `model_call`, and a grant set with a model resource that asks.
#[test]
fn rules_that_would_deny_every_model_call_do_not_compile() {
    let compile = |extra: &str| {
        let vars = andromeda_policy::PathVars {
            andromeda_home: "/vol".into(),
            workspace: "/workspace".into(),
            lisa_home: "/vol/lisa".into(),
            aliases: vec![],
        };
        andromeda_policy::RuleSet::compile(
            andromeda_policy::RuleSource {
                name: "builtin",
                text: include_str!("../builtin/builtin.toml"),
            },
            &[andromeda_policy::RuleSource {
                name: "60",
                text: extra,
            }],
            &vars,
        )
    };
    let e = compile(
        "schema = 1\nconfirm = [{ id = \"models\", actions = [\"model_call\"], policy = \"always\" }]",
    )
    .unwrap_err();
    assert_eq!(e.table, "confirm", "{e:?}");
    for policy in ["once_per_session", "always"] {
        let e = compile(&format!(
            "schema = 1\n[grant_set.m]\nresources = [{{type=\"model\", provider=\"anthropic\", models=[\"claude-*\"]}}]\nconfirmation = \"{policy}\"\n"
        ))
        .unwrap_err();
        assert_eq!(e.table, "grant_set", "{e:?}");
    }
    assert!(
        compile("schema = 1\n[grant_set.m]\nresources = [{type=\"model\", provider=\"anthropic\", models=[\"claude-*\"]}]\n")
            .is_ok()
    );
    // A grant that asks anyway (issued otherwise) still denies, never asks.
    let f = with(
        without_models(fixture()),
        confirmation(
            grant(
                95,
                json!({"type":"model","provider":"anthropic","models":["claude-*"]}),
            ),
            "always",
        ),
    );
    let v = f.one(model("anthropic", "claude-x"));
    assert_eq!((v.effect, codes(&v)), (Effect::Deny, vec!["no_grant"]));
}

#[test]
fn other_managers_get_no_offered_grant() {
    let mut f = fixture();
    let approved = sourced(
        grant(
            110,
            json!({"type":"package","manager":"other","names":["x"],"operations":["install"]}),
        ),
        json!({"from":"approval","approval":OTHER}),
    );
    f.env.grants.push(approved);
    let other =
        json!({"kind":"package_change","manager":"other","operation":"install","packages":["x"]});
    let v = f.one(other);
    // Not covered by an approved grant, and no grant is offered that never could be.
    assert_eq!(codes(&v), ["grant_required"]);
    assert_eq!(v.approval.unwrap().0.offered_grants.len(), 0);
}

#[test]
fn one_grant_must_cover_every_name_and_the_operation() {
    let mut f = fixture();
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Package { .. }));
    let mut f = with(f, package_grant(120, &["git"], &["install"], "never"));
    f.env
        .grants
        .push(package_grant(121, &["jq"], &["install"], "never"));
    // Two grants that each cover one name do not cover both.
    assert_eq!(
        codes(&f.one(package("install", &["git", "jq"]))),
        ["grant_required"]
    );
    assert_eq!(f.one(package("install", &["git"])).effect, Effect::Allow);
    // An install grant does not cover an upgrade, and names are exact.
    assert_eq!(
        codes(&f.one(package("upgrade", &["git"]))),
        ["grant_required"]
    );
    assert_eq!(
        codes(&f.one(package("install", &["Git"]))),
        ["grant_required"]
    );
}

#[test]
fn a_model_grant_budget_stops_model_calls() {
    let mut f = without_models(fixture());
    let mut limited = grant(
        130,
        json!({"type":"model","provider":"anthropic","models":["*"]}),
    );
    limited.budget = Some(Box::new(andromeda_core::Budget {
        requests: Some(1),
        ..Default::default()
    }));
    f.grant_usage.insert(
        limited.id,
        andromeda_core::Usage {
            requests: 1,
            ..Default::default()
        },
    );
    f.env.grants.push(limited);
    assert_eq!(
        codes(&f.one(model("anthropic", "claude-x"))),
        ["budget_exhausted"]
    );
}

#[test]
fn cooperative_egress_confirms_executions_that_could_reach_person_issued_hosts() {
    let mut f = fixture().with_posture(posture_json("disposable", "cooperative", &[]));
    let run = |f: &Fixture| {
        let mut e = exec("curl", &[], "/workspace");
        e["network"] = json!("allowlist");
        f.one(e)
    };
    // Only generation grants: the execution's allowlist holds nothing a person issued.
    assert_eq!(run(&f).effect, Effect::Allow);
    f.env.grants.push(sourced(
        grant(
            140,
            json!({"type":"network","host":{"match":"exact","host":"example.org"},"port":443}),
        ),
        json!({"from":"operator"}),
    ));
    let v = run(&f);
    assert_eq!(v.effect, Effect::Ask);
    assert!(codes(&v).contains(&"egress_not_enforced"));
    // An operator exec grant is confirmed per use the same way.
    let mut f = fixture().with_posture(posture_json("disposable", "cooperative", &[]));
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Exec { .. }));
    f.env.grants.push(sourced(
        grant(
            141,
            json!({"type":"exec","programs":"any","cwd_roots":["/workspace"],"network":"allowlist"}),
        ),
        json!({"from":"operator"}),
    ));
    assert!(codes(&run(&f)).contains(&"egress_not_enforced"));
}
