//! T02-5: the per-call algorithm of T02 §4.7, step by step.
#![allow(clippy::needless_pass_by_value)] // JSON fixtures read better by value

mod common;

use andromeda_core::{Action, CallRequest, Effect, Grant, Principal, RiskLevel, Usage};
use andromeda_policy::approval_digest;
use common::*;
use serde_json::{Value, json};

/// The shared fixture with `example.org` on LISA's list
/// ([`LISA_REACHES_EXAMPLE`]): the network requests here stand for calls
/// that ask (release item 56).
fn fixture() -> Fixture {
    common::fixture().lisa_reaches_example()
}

#[test]
fn step0_structure_and_envelope_deny_the_whole_call_unrated() {
    let base = fixture();
    let ok = base.one(read("/workspace/a"));
    assert_eq!((ok.effect, codes(&ok)), (Effect::Allow, vec![]));

    let mut f = fixture();
    f.stopped = true;
    let v = f.one(read("/workspace/a"));
    assert_eq!(
        (v.effect, v.risk, codes(&v)),
        (Effect::Deny, None, vec!["stopped"])
    );

    let mut f = fixture();
    f.principal = Principal::Operator;
    assert_eq!(codes(&f.one(read("/workspace/a"))), ["principal_mismatch"]);

    for (issued, expires) in [
        ("2026-12-03T01:00:01Z", "2026-12-03T12:00:00Z"),
        ("2026-12-03T00:00:00Z", "2026-12-03T01:00:00Z"),
    ] {
        let mut f = fixture();
        f.env.issued_at = issued.parse().unwrap();
        f.env.expires_at = expires.parse().unwrap();
        assert_eq!(codes(&f.one(read("/workspace/a"))), ["envelope_expired"]);
    }

    let mut f = fixture();
    f.env.generation = andromeda_core::GenerationId::new(2).unwrap();
    assert_eq!(codes(&f.one(read("/workspace/a"))), ["envelope_stale"]);
    let f = fixture();
    let moved = f.posture.clone();
    let mut f = f.with_posture(moved);
    f.posture.egress_control = andromeda_core::EgressControl::Cooperative;
    assert_eq!(codes(&f.one(read("/workspace/a"))), ["envelope_stale"]);

    let f = fixture();
    let shape = |actions: Vec<Value>| {
        let v = f.run(Value::Array(actions)).0;
        assert_eq!((v.risk, codes(&v)), (None, vec!["unsupported_call_shape"]));
    };
    shape(vec![]);
    shape(vec![read("/workspace/a"); 17]);
    shape(vec![
        exec("ls", &[], "/workspace"),
        exec("ls", &[], "/workspace"),
    ]);
    assert_eq!(
        f.run(json!(vec![read("/workspace/a"); 16])).0.effect,
        Effect::Allow
    );
}

#[test]
fn step1_invalid_actions_are_unrated_denials() {
    let f = fixture();
    let mut request: CallRequest = serde_json::from_value(json!({"call":CALL,"tool":"bash",
      "actions":[read("/workspace/a")],"summary":"t","input_digest":DIGEST}))
    .unwrap();
    request.actions.push(Action::ReadFile {
        path: "relative/path".into(),
    });
    let v = f.run_request(&request);
    assert_eq!((v.effect, v.risk), (Effect::Deny, None));
    assert_eq!(codes(&v), ["invalid_action"]);
    request.actions[1] = Action::NetworkRequest {
        host: "127.1".into(),
        port: None,
    };
    assert_eq!(codes(&f.run_request(&request)), ["invalid_action"]);
}

#[test]
fn step2_the_permission_mode_bounds_mutating_actions() {
    let mut f = fixture();
    f.env.mode = andromeda_core::PermissionMode::ReadOnly;
    let v = f.one(write("/workspace/a"));
    assert_eq!(
        (v.effect, v.risk),
        (Effect::Deny, Some(RiskLevel::L1Sandboxed))
    );
    assert_eq!(codes(&v), ["mode_read_only"]);
    assert_eq!(f.one(read("/workspace/a")).effect, Effect::Allow);
    assert_eq!(f.one(exec("ls", &[], "/workspace")).effect, Effect::Deny);

    let mut f = fixture();
    f.env.mode = andromeda_core::PermissionMode::AskMutating;
    let v = f.one(write("/workspace/a"));
    assert_eq!(v.effect, Effect::Ask);
    assert!(codes(&v).contains(&"mode_ask_mutating"));
    assert!(codes(&v).contains(&"needs_confirmation"));
    assert_eq!(f.one(read("/workspace/a")).effect, Effect::Allow);
    // Once this write is confirmed in this session, the same write passes;
    // another path still asks (T02 §9 item 12).
    f.confirmed
        .insert(rule_key("mode_ask_mutating", "write_file", "/workspace/a"));
    let v = f.one(write("/workspace/a"));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Allow, vec!["confirmed_this_session"])
    );
    assert_eq!(f.one(write("/workspace/b")).effect, Effect::Ask);
    // A grant's key is not the mode's.
    f.confirmed.clear();
    f.confirmed
        .insert(grant_key(f.env.grants[0].id, "write_file", "/workspace/a"));
    assert_eq!(f.one(write("/workspace/a")).effect, Effect::Ask);
}

#[test]
fn step3_ring0_changes_are_unrated_denials_even_in_mixed_calls() {
    let f = fixture();
    let change = json!({"kind":"harness_change","change":SESSION,"content_digest":DIGEST,
      "classification":{"ring":"ring0","direction":"neutral","kinds":["policy_rule"],"executable":false,
      "adds_egress":[],"adds_secret_refs":[],"packages":[]}});
    let (v, _) = f.run(json!([read("/workspace/a"), change]));
    assert_eq!((v.effect, v.risk), (Effect::Deny, None));
    assert!(codes(&v).contains(&"ring0_immutable"));
}

#[test]
fn step4_deny_rules_win_over_any_grant() {
    let mut f = fixture();
    // Even a whole-filesystem read-write grant cannot reach the protected roots.
    f.env.grants.push(grant(
        20,
        json!({"type":"files","root":"/","access":"read_write"}),
    ));
    for path in [
        "/vol/kernel/secrets/x",
        "/vol/workspace/../kernel/secrets/x",
        "/vol/generations/1",
        "/vol/logs/x",
        "/etc/andromeda/andromedad.toml",
        "/run/andromeda/andromedad.sock",
        "/boot/vmlinuz",
    ] {
        let v = f.one(read(path));
        assert_eq!(
            (v.effect, codes(&v)[0]),
            (Effect::Deny, "deny_rule"),
            "{path}"
        );
    }
    for path in [
        "/etc/passwd",
        "/usr/include/stdio.h",
        "/vol/harness/tools/x",
    ] {
        assert_eq!(f.one(read(path)).effect, Effect::Allow, "{path}");
        let v = f.one(write(path));
        assert_eq!(codes(&v), ["deny_rule"], "{path}");
    }
    // Deleting or moving an ancestor takes the protected subtree with it.
    for action in [
        json!({"kind":"delete_file","path":"/vol"}),
        json!({"kind":"move_file","source":"/vol","destination":"/tmp/x"}),
        json!({"kind":"move_file","source":"/tmp/x","destination":"/vol"}),
    ] {
        assert_eq!(codes(&f.one(action.clone())), ["deny_rule"], "{action}");
    }
    assert_eq!(
        f.one(json!({"kind":"delete_file","path":"/workspace/tmp"}))
            .effect,
        Effect::Allow
    );
    // LISA_HOME is closed to the tool principal only: executions run as the tool.
    assert_eq!(f.one(read("/vol/lisa/memory.md")).effect, Effect::Allow);
    f.env.grants.push(grant(
        21,
        json!({"type":"exec","programs":"any","cwd_roots":["/"],"network":"none"}),
    ));
    assert_eq!(codes(&f.one(exec("ls", &[], "/vol/lisa"))), ["deny_rule"]);
    let mut roots = exec("make", &[], "/workspace");
    roots["write_roots"] = json!(["/vol"]);
    assert!(codes(&f.one(roots)).contains(&"deny_rule"));

    for (host, port) in [
        ("169.254.169.254", Some(80)),
        ("metadata.google.internal", None),
        ("Sub.Metadata.Google.Internal.", Some(443)),
        ("127.0.0.1", Some(7780)),
        ("localhost", Some(5757)),
        ("::1", Some(7777)),
        // No explicit port may still reach a listed one.
        ("127.0.0.1", None),
    ] {
        let v = f.one(net(host, port));
        assert_eq!(codes(&v)[0], "deny_rule", "{host} {port:?}");
    }
    // Not a deny rule: a host LISA's list does not hold (release item 56).
    let v = f.one(net("127.0.0.1", Some(3000)));
    assert_eq!(codes(&v), ["no_grant"]);

    for program in [
        "sudo",
        "/usr/bin/sudo",
        "andromeda-sandbox",
        "/sbin/modprobe",
    ] {
        assert_eq!(
            codes(&f.one(exec(program, &[], "/workspace"))),
            ["deny_rule"],
            "{program}"
        );
    }
    let push = f.one(exec("git", &["push", "origin"], "/workspace"));
    assert_eq!(
        (push.effect, codes(&push)[0]),
        (Effect::Ask, "needs_confirmation")
    );
    assert_eq!(
        f.one(exec("git", &["status"], "/workspace")).effect,
        Effect::Allow
    );

    let buy = f.one(json!({"kind":"external_call","service":"shop","operation":"purchase"}));
    assert_eq!((buy.effect, codes(&buy)[0]), (Effect::Deny, "human_only"));
    assert_eq!(buy.risk, Some(RiskLevel::L3ExternalSideEffect));
}

#[test]
fn step5_coverage_asks_or_denies_by_template_and_askability() {
    let mut f = fixture();
    f.env.grants.retain(|g| !matches!(g.resource, andromeda_core::Resource::Files { ref root, .. } if root.as_os_str() == "/"));
    let v = f.one(read("/opt/data"));
    assert_eq!((v.effect, codes(&v)), (Effect::Ask, vec!["grant_required"]));
    let (subject, digest) = v.approval.clone().unwrap();
    assert_eq!(
        serde_json::to_value(&subject.offered_grants).unwrap(),
        json!([{"type":"files","root":"/opt/data","access":"read"}])
    );
    assert_eq!(approval_digest(&subject), digest);
    // Not askable: model calls and uncovered harness changes.
    let model =
        f.one(json!({"kind":"model_call","provider":"openai","model":"gpt","purpose":"chat"}));
    assert_eq!(
        (model.effect, codes(&model)),
        (Effect::Deny, vec!["no_grant"])
    );
    // A channel session denies what it does not cover.
    f.env.origin = serde_json::from_value(json!({"origin":"channel","name":"room"})).unwrap();
    assert_eq!(codes(&f.one(read("/opt/data"))), ["no_grant"]);
    // A grant for another session or principal is not a candidate.
    let mut f = fixture();
    let mut foreign = grant(30, json!({"type":"files","root":"/opt","access":"read"}));
    foreign.session = Some(OTHER.parse().unwrap());
    let mut operator = grant(31, json!({"type":"files","root":"/opt","access":"read"}));
    operator.issued_to = Principal::Operator;
    f.env.origin = serde_json::from_value(json!({"origin":"heartbeat"})).unwrap();
    f.env.grants = vec![foreign, operator];
    assert_eq!(codes(&f.one(read("/opt/a"))), ["no_grant"]);
    // Expired grants are named as such.
    f.env.grants[0].session = None;
    f.env.grants[0].expires_at = Some(now());
    assert_eq!(codes(&f.one(read("/opt/a"))), ["grant_expired"]);
}

#[test]
fn step5_personal_mounts_need_a_grant_a_person_issued() {
    let f = fixture().with_posture(posture_json("personal", "enforced", &["/home/me"]));
    let mut f = f;
    f.env.origin = serde_json::from_value(json!({"origin":"channel","name":"room"})).unwrap();
    assert_eq!(codes(&f.one(read("/home/me/notes"))), ["no_grant"]);
    assert_eq!(f.one(read("/opt/x")).effect, Effect::Allow);
    let mut approved = grant(
        40,
        json!({"type":"files","root":"/home/me","access":"read"}),
    );
    approved.source = serde_json::from_value(json!({"from":"approval","approval":OTHER})).unwrap();
    f.env.grants.push(approved);
    assert_eq!(f.one(read("/home/me/notes")).effect, Effect::Allow);
}

#[test]
fn step6_grant_and_session_budgets_count_this_call_too() {
    let mut f = fixture();
    let mut limited = grant(50, json!({"type":"files","root":"/data","access":"read"}));
    limited.budget = Some(Box::new(andromeda_core::Budget {
        uses: Some(2),
        ..Default::default()
    }));
    f.env.grants.insert(0, limited.clone());
    f.env.grants.retain(|g| !matches!(&g.resource, andromeda_core::Resource::Files { root, .. } if root.as_os_str() == "/"));
    f.grant_usage.insert(
        limited.id,
        Usage {
            uses: 1,
            ..Default::default()
        },
    );
    assert_eq!(f.one(read("/data/a")).effect, Effect::Allow);
    let (v, _) = f.run(json!([read("/data/a"), read("/data/b")]));
    assert!(codes(&v).contains(&"budget_exhausted"), "{v:?}");
    f.grant_usage.insert(
        limited.id,
        Usage {
            uses: 2,
            ..Default::default()
        },
    );
    assert_eq!(codes(&f.one(read("/data/a"))), ["budget_exhausted"]);

    let mut f = fixture();
    f.session_usage.uses = 99;
    assert_eq!(f.one(read("/workspace/a")).effect, Effect::Allow);
    let (v, _) = f.run(json!([read("/workspace/a"), read("/workspace/b")]));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Deny, vec!["budget_exhausted"])
    );
    assert!(v.reasons[0].message.contains("uses"));

    // A dimension an action does not use never blocks it.
    let mut f = fixture();
    f.env.budget.wall_seconds = Some(0);
    assert_eq!(f.one(read("/workspace/a")).effect, Effect::Allow);
    assert_eq!(
        codes(&f.one(exec("ls", &[], "/workspace"))),
        ["budget_exhausted"]
    );
}

#[test]
fn step7_isolation_and_brokers_follow_the_channel_table() {
    let mut f = fixture();
    f.executor.level = andromeda_core::IsolationLevel::None;
    assert_eq!(
        codes(&f.one(exec("ls", &[], "/workspace"))),
        ["posture_violation"]
    );
    assert_eq!(f.one(read("/workspace/a")).effect, Effect::Allow);
    let mut f = fixture();
    f.harness.level = andromeda_core::IsolationLevel::None;
    assert_eq!(codes(&f.one(read("/workspace/a"))), ["posture_violation"]);

    // A sandbox stands in for a microVM only in a disposable container.
    let f = fixture().with_posture(posture_json("personal", "enforced", &[]));
    assert_eq!(
        codes(&f.one(exec("ls", &[], "/workspace"))),
        ["posture_violation"]
    );
    let mut f = f;
    f.executor
        .features
        .insert(andromeda_core::SandboxFeature::PersonalDataHidden);
    assert_eq!(f.one(exec("ls", &[], "/workspace")).effect, Effect::Allow);

    let mut f = fixture();
    f.brokers.gateway = false;
    let model =
        json!({"kind":"model_call","provider":"anthropic","model":"claude-x","purpose":"chat"});
    assert_eq!(codes(&f.one(model.clone())), ["posture_violation"]);
    f.brokers.gateway = true;
    assert_eq!(f.one(model).effect, Effect::Allow);
    f.brokers.privileged_executor = false;
    let install =
        json!({"kind":"package_change","manager":"apt","operation":"install","packages":["git"]});
    assert!(codes(&f.one(install)).contains(&"posture_violation"));

    let f = fixture().with_posture(posture_json("disposable", "none", &[]));
    assert!(codes(&f.one(net("github.com", Some(443)))).contains(&"posture_violation"));
    // Cooperative egress: only generation grants pass without asking each time.
    let mut f = fixture().with_posture(posture_json("disposable", "cooperative", &[]));
    assert_eq!(f.one(net("github.com", Some(443))).effect, Effect::Allow);
    let mut approved = grant(
        60,
        json!({"type":"network","host":{"match":"exact","host":"example.org"},"port":443}),
    );
    approved.source = serde_json::from_value(json!({"from":"operator"})).unwrap();
    f.env.grants.push(approved);
    let v = f.one(net("example.org", Some(443)));
    assert_eq!(v.effect, Effect::Ask);
    assert!(codes(&v).contains(&"egress_not_enforced"));
}

#[test]
fn step8_confirmation_rules_apply_on_top_of_grants() {
    let f = fixture();
    let send = f.one(json!({"kind":"external_call","service":"mail","operation":"send"}));
    assert_eq!(
        (send.effect, codes(&send)[0]),
        (Effect::Ask, "needs_confirmation")
    );
    let remove =
        json!({"kind":"package_change","manager":"apt","operation":"remove","packages":["git"]});
    assert_eq!(f.one(remove).effect, Effect::Ask);
    let set = json!({"kind":"system_change","key":"timezone"});
    assert_eq!(f.one(set).effect, Effect::Ask);

    let f = Fixture {
        rules: rules_with(
            "schema = 1\nconfirm = [{ id = \"hooks\", actions = [\"write_file\"], path_roots = [\"${workspace}/.git/hooks\"], policy = \"always\" }]",
        ),
        ..fixture()
    };
    let v = f.one(write("/vol/workspace/.git/hooks/pre-commit"));
    assert_eq!(v.effect, Effect::Ask);
    assert!(v.reasons.iter().any(|r| r.message.contains("hooks")));
    assert_eq!(f.one(write("/workspace/.git/config")).effect, Effect::Allow);
}

#[test]
fn step9_once_per_session_grants_ask_once() {
    let mut f = fixture();
    let once: Grant = serde_json::from_value(grant_value(
        70,
        json!({"type":"network","host":{"match":"exact","host":"example.org"},"port":443}),
        "once_per_session",
    ))
    .unwrap();
    f.env.grants.push(once.clone());
    let v = f.one(net("example.org", Some(443)));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Ask, vec!["needs_confirmation"])
    );
    f.confirmed
        .insert(grant_key(once.id, "network_request", "example.org:443"));
    let v = f.one(net("example.org", Some(443)));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Allow, vec!["confirmed_this_session"])
    );
    // Another port is another target.
    assert_eq!(f.one(net("example.org", Some(8443))).effect, Effect::Ask);
    // An "always" grant asks every time.
    let mut f = fixture();
    let always: Grant = serde_json::from_value(grant_value(
        71,
        json!({"type":"network","host":{"match":"exact","host":"example.org"},"port":443}),
        "always",
    ))
    .unwrap();
    f.confirmed
        .insert(grant_key(always.id, "network_request", "example.org:443"));
    f.env.grants.push(always);
    assert_eq!(f.one(net("example.org", Some(443))).effect, Effect::Ask);
}

#[test]
fn step10_composition_risk_reasons_and_charges() {
    let f = fixture();
    let (v, _) = f.run(json!([
        read("/workspace/a"),
        net("example.org", Some(443)),
        write("/etc/x")
    ]));
    assert_eq!(
        (v.effect, v.risk),
        (Effect::Deny, Some(RiskLevel::L3ExternalSideEffect))
    );
    // A denial also lists what would have needed asking, in request order.
    assert_eq!(codes(&v), ["grant_required", "deny_rule"]);
    let (v, _) = f.run(json!([read("/workspace/a"), net("example.org", Some(443))]));
    assert_eq!((v.effect, codes(&v)), (Effect::Ask, vec!["grant_required"]));

    let model =
        json!({"kind":"model_call","provider":"anthropic","model":"claude-x","purpose":"chat"});
    let (v, _) = f.run(json!([read("/workspace/a"), model]));
    assert_eq!(
        (v.effect, v.risk),
        (Effect::Allow, Some(RiskLevel::L3ExternalSideEffect))
    );
    let session: Vec<_> = v
        .charges
        .iter()
        .filter(|c| c.grant.is_none())
        .map(|c| (c.usage.uses, c.usage.requests))
        .collect();
    assert_eq!(session, [(1, 0), (1, 1)]);
    let granted: Vec<_> = v
        .charges
        .iter()
        .filter_map(|c| c.grant.map(|g| (g, c.usage.requests)))
        .collect();
    assert_eq!(granted, [(f.env.grants[0].id, 0), (f.env.grants[5].id, 1)]);

    // A move covered by one grant on both ends is charged once to it.
    let (v, _) =
        f.run(json!([{"kind":"move_file","source":"/workspace/a","destination":"/workspace/b"}]));
    assert_eq!(v.charges.len(), 2);
}

#[test]
fn allowed_executions_carry_the_tightest_constraints() {
    let mut f = fixture();
    f.session_usage.wall_seconds = 28_790;
    let mut big = exec("cargo", &["test"], "/workspace");
    big["limits"] = json!({"wall_seconds":100_000,"cpu_seconds":30,"memory_bytes":null,
      "max_processes":99_999,"output_bytes":999_999_999});
    big["network"] = json!("full");
    let v = f.one(big.clone());
    // The factory exec grant allows at most allowlist; full is not covered.
    assert_eq!(codes(&v), ["grant_required"]);
    big["network"] = json!("allowlist");
    let v = f.one(big);
    assert_eq!(v.effect, Effect::Allow);
    let c = v.constraints.unwrap();
    assert_eq!(c.profile, "workspace");
    assert_eq!(c.limits.wall_seconds, 10, "session wall budget remaining");
    assert_eq!(c.limits.cpu_seconds, Some(30));
    assert_eq!(c.limits.memory_bytes, Some(4_294_967_296));
    assert_eq!(c.limits.max_processes, Some(1024));
    assert_eq!(c.limits.output_bytes, 8_388_608);
    assert_eq!(c.network, andromeda_core::NetworkNeed::Allowlist);
    assert_eq!(c.write_roots, [std::path::PathBuf::from("/workspace")]);

    let mut f = fixture().with_posture(posture_json("personal", "enforced", &[]));
    f.executor
        .features
        .insert(andromeda_core::SandboxFeature::PersonalDataHidden);
    f.tool_profile = Some("repo-digest");
    let mut e = exec("ls", &[], "/workspace");
    e["network"] = json!("allowlist");
    e["write_roots"] = json!(["/workspace/out"]);
    let c = f.one(e).constraints.unwrap();
    assert_eq!(c.profile, "repo-digest");
    assert_eq!(c.write_roots, [std::path::PathBuf::from("/workspace/out")]);
}

#[test]
fn ask_subjects_bind_everything_that_was_decided_on() {
    let f = fixture();
    let (v, request) = f.run(json!([net("example.org", Some(443))]));
    let (subject, digest) = v.approval.unwrap();
    assert_eq!(subject.call, request.call);
    assert_eq!(subject.actions, request.actions);
    assert_eq!(subject.reason_codes, ["grant_required"]);
    assert!(!subject.tainted);
    assert_eq!(subject.posture_digest, f.env.posture_digest);
    // Same request, same digest; any change to the request changes it.
    assert_eq!(
        f.run(json!([net("example.org", Some(443))]))
            .0
            .approval
            .unwrap()
            .1,
        digest
    );
    assert_ne!(
        f.run(json!([net("example.org", Some(8443))]))
            .0
            .approval
            .unwrap()
            .1,
        digest
    );
}

#[test]
fn deleting_or_moving_an_ancestor_of_a_personal_mount_needs_a_person() {
    let mut f = fixture().with_posture(posture_json("personal", "enforced", &["/workspace/docs"]));
    f.executor
        .features
        .insert(andromeda_core::SandboxFeature::PersonalDataHidden);
    // Even confirmed writes in the workspace do not cover it.
    for path in ["/workspace", "/workspace/src/a.rs"] {
        f.confirmed
            .insert(rule_key("mode_ask_mutating", "write_file", path));
    }
    f.env.mode = andromeda_core::PermissionMode::AskMutating;
    for action in [
        json!({"kind":"delete_file","path":"/workspace"}),
        json!({"kind":"move_file","source":"/workspace","destination":"/tmp/w"}),
    ] {
        let v = f.one(action.clone());
        assert_eq!(v.effect, Effect::Ask, "{action}");
        assert!(codes(&v).contains(&"grant_required"), "{action}: {v:?}");
    }
    let mut e = exec("make", &[], "/workspace/src");
    e["write_roots"] = json!(["/workspace"]);
    e["network"] = json!("allowlist");
    assert!(codes(&f.one(e)).contains(&"grant_required"));
    // The confirmed write itself still passes.
    assert_eq!(f.one(write("/workspace/src/a.rs")).effect, Effect::Allow);
}

#[test]
fn denial_reasons_survive_the_per_action_cap() {
    let mut f = fixture().with_posture(posture_json("personal", "enforced", &[]));
    f.env.mode = andromeda_core::PermissionMode::AskMutating;
    let mut e = exec("make", &[], "/workspace");
    e["write_roots"] = json!((0..9).map(|i| format!("/srv/out{i}")).collect::<Vec<_>>());
    let v = f.one(e);
    assert_eq!(v.effect, Effect::Deny);
    assert_eq!(codes(&v)[0], "posture_violation", "{v:?}");
    assert!(v.reasons.len() <= 8);
}

#[test]
fn reasoning_still_spends_the_session_budget() {
    let mut f = fixture();
    f.session_usage.uses = 100;
    let v = f.one(json!({"kind":"reason"}));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Deny, vec!["budget_exhausted"])
    );
}

static RESOLVE: fn(&str) -> Option<std::path::PathBuf> =
    |name| (name == "make").then(|| std::path::PathBuf::from("/usr/bin/make"));

fn resolve(name: &str) -> Option<std::path::PathBuf> {
    RESOLVE(name)
}

#[test]
fn bare_program_grants_are_offered_and_matched_through_the_trusted_path() {
    let mut f = fixture();
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Exec { .. }));
    // Without a resolver no grant is offered for a bare name: it could never match.
    let v = f.one(exec("make", &[], "/workspace"));
    assert_eq!(v.approval.unwrap().0.offered_grants.len(), 0);
    f.resolve = Some(&resolve);
    let v = f.one(exec("make", &[], "/workspace"));
    let offered = v.approval.unwrap().0.offered_grants;
    assert_eq!(
        serde_json::to_value(&offered).unwrap(),
        json!([{"type":"exec","programs":{"list":["/usr/bin/make"]},"cwd_roots":["/workspace"],"network":"none"}])
    );
    // Once granted (for example for the session), the bare name is covered.
    let mut approved = grant(
        200,
        json!({"type":"exec","programs":{"list":["/usr/bin/make"]},"cwd_roots":["/workspace"],"network":"none"}),
    );
    approved.source = serde_json::from_value(json!({"from":"approval","approval":OTHER})).unwrap();
    f.env.grants.push(approved);
    assert_eq!(f.one(exec("make", &[], "/workspace")).effect, Effect::Allow);
    assert_eq!(
        codes(&f.one(exec("cc", &[], "/workspace"))),
        ["grant_required"]
    );
}

#[test]
fn coverage_sees_alias_spellings_as_their_canonical_path() {
    let f = fixture();
    assert_eq!(
        f.one(write("/vol/workspace/src/a.rs")).effect,
        Effect::Allow
    );
    let mut e = exec("ls", &[], "/vol/workspace");
    e["write_roots"] = json!(["/vol/workspace/out"]);
    assert_eq!(f.one(e).effect, Effect::Allow);
}

#[test]
fn moving_a_parent_of_a_confirmed_root_needs_its_confirmation() {
    let f = Fixture {
        rules: rules_with(
            "schema = 1\nconfirm = [{ id = \"hooks\", actions = [\"move_file\", \"delete_file\"], path_roots = [\"${workspace}/.git/hooks\"], policy = \"always\" }]",
        ),
        ..fixture()
    };
    for action in [
        json!({"kind":"move_file","source":"/workspace/.git","destination":"/workspace/old-git"}),
        json!({"kind":"delete_file","path":"/workspace/.git"}),
    ] {
        assert_eq!(f.one(action.clone()).effect, Effect::Ask, "{action}");
    }
    assert_eq!(
        f.one(json!({"kind":"delete_file","path":"/workspace/.gitignore"}))
            .effect,
        Effect::Allow
    );
}

#[test]
fn a_change_digest_must_match_the_stored_change() {
    let f = fixture();
    let change = json!({"kind":"harness_change","change":SESSION,"content_digest":"1".repeat(64),
      "classification":{"ring":"ring2","direction":"neutral","kinds":["memory"],"executable":false,
      "adds_egress":[],"adds_secret_refs":[],"packages":[]}});
    let mut f = f;
    f.env.grants.push(grant(
        210,
        json!({"type":"harness","max_ring":"ring2","kinds":["memory"],"allow_executable":false}),
    ));
    let v = f.one(change);
    assert_eq!(v.effect, Effect::Deny);
    assert!(codes(&v).contains(&"classification_mismatch"), "{v:?}");
}

/// A plain Ring 2 change is rated L1 and applied by the capability store,
/// so the isolation check does not apply to it. It used to be refused with
/// `posture_violation`, because a brokered channel never meets L1. With
/// the §4.10 table (T02-10) row 9 allows it.
#[test]
fn a_plain_ring2_change_is_not_refused_for_isolation() {
    let classification = json!({"ring":"ring2","direction":"neutral","kinds":["memory"],
      "executable":false,"adds_egress":[],"adds_secret_refs":[],"packages":[]});
    let mut f = fixture();
    f.env.grants.push(grant(
        210,
        json!({"type":"harness","max_ring":"ring2","kinds":["memory"],"allow_executable":false}),
    ));
    f.change = Some(stored_change(
        SESSION.parse().unwrap(),
        &"1".repeat(64),
        andromeda_core::GenerationId::new(1).unwrap(),
        serde_json::from_value(classification.clone()).unwrap(),
    ));
    let v = f.one(
        json!({"kind":"harness_change","change":SESSION,"content_digest":"1".repeat(64),
      "classification":classification}),
    );
    assert_eq!(
        (v.effect, v.risk, codes(&v)),
        (
            Effect::Allow,
            Some(andromeda_core::RiskLevel::L1Sandboxed),
            vec![]
        ),
        "{v:?}"
    );
}

/// A session of `principal` holding a harness grant, with the stored
/// change of `class`.
fn change_fixture(class: &Value, principal: Principal, tainted: bool, separation: &str) -> Fixture {
    let mut f = fixture();
    f.principal = principal;
    f.env.issued_to = principal;
    let mut posture = posture_json("disposable", "enforced", &[]);
    posture.principal_separation = serde_json::from_value(json!(separation)).unwrap();
    f = f.with_posture(posture);
    if tainted {
        f.taint
            .record(
                serde_json::from_value(
                    json!({"kind":"web","reference":"https://x","call":null,"at":now()}),
                )
                .unwrap(),
            )
            .unwrap();
    }
    let mut harness = grant(
        210,
        json!({"type":"harness","max_ring":"ring1","kinds":["memory","policy_rule","tool","package"],
               "allow_executable":true}),
    );
    harness.issued_to = principal;
    f.env.grants.push(harness);
    f.change = Some(stored_change(
        SESSION.parse().unwrap(),
        &"1".repeat(64),
        andromeda_core::GenerationId::new(1).unwrap(),
        serde_json::from_value(class.clone()).unwrap(),
    ));
    f
}

fn change_action(class: &Value) -> Value {
    json!({"kind":"harness_change","change":SESSION,"content_digest":"1".repeat(64),
           "classification":class})
}

fn class(
    ring: &str,
    direction: &str,
    kind: &str,
    executable: bool,
    egress: &[&str],
    secrets: &[&str],
    packages: &[&str],
) -> Value {
    json!({"ring":ring,"direction":direction,"kinds":[kind],"executable":executable,
           "adds_egress":egress,"adds_secret_refs":secrets,"packages":packages})
}

/// T02-10: the §4.10 table, row by row, for a change T08 stored with this
/// classification (rows 1 and 2 are the risk floor and grant coverage).
#[test]
#[allow(clippy::too_many_lines)] // the §4.10 table, one row per line
fn harness_changes_follow_the_three_ring_table() {
    let run = |class: Value, principal: Principal, tainted: bool, separation: &str| {
        change_fixture(&class, principal, tainted, separation).one(change_action(&class))
    };
    let h = Principal::Harness;
    let plain2 = class("ring2", "neutral", "memory", false, &[], &[], &[]);
    let loosen1 = class("ring1", "loosen", "policy_rule", false, &[], &[], &[]);
    let tighten1 = class("ring1", "tighten", "policy_rule", false, &[], &[], &[]);
    let exec2 = class("ring2", "neutral", "tool", true, &[], &[], &[]);
    for (name, v, effect, want) in [
        // Row 1.
        (
            "ring 0",
            run(
                class("ring0", "neutral", "memory", false, &[], &[], &[]),
                h,
                false,
                "full",
            ),
            Effect::Deny,
            "ring0_immutable",
        ),
        // Row 3: the operator's proposal, separated principals, even tainted and loosening.
        (
            "operator",
            run(loosen1.clone(), Principal::Operator, true, "full"),
            Effect::Allow,
            "operator_proposed",
        ),
        // ... but not when principals share a uid.
        (
            "operator degraded",
            run(loosen1.clone(), Principal::Operator, false, "degraded"),
            Effect::Ask,
            "ring1_loosen",
        ),
        // Row 4: Ring 1 in a tainted session, whatever the direction.
        (
            "ring 1 tainted",
            run(tighten1.clone(), h, true, "full"),
            Effect::Ask,
            "tainted_session",
        ),
        // Row 5.
        (
            "ring 1 loosen",
            run(loosen1, h, false, "full"),
            Effect::Ask,
            "ring1_loosen",
        ),
        // Row 6.
        (
            "ring 1 tighten",
            run(tighten1, h, false, "full"),
            Effect::Allow,
            "",
        ),
        // Row 7, with `tainted_session` beside it when tainted.
        (
            "ring 2 executable",
            run(exec2.clone(), h, false, "full"),
            Effect::Ask,
            "executable_content",
        ),
        (
            "ring 2 executable tainted",
            run(exec2, h, true, "full"),
            Effect::Ask,
            "tainted_session",
        ),
        // Row 8.
        (
            "adds egress",
            run(
                class(
                    "ring2",
                    "neutral",
                    "memory",
                    false,
                    &["api.example.com"],
                    &[],
                    &[],
                ),
                h,
                false,
                "full",
            ),
            Effect::Ask,
            "adds_egress",
        ),
        (
            "adds secret",
            run(
                class(
                    "ring2",
                    "neutral",
                    "memory",
                    false,
                    &[],
                    &["github_token"],
                    &[],
                ),
                h,
                false,
                "full",
            ),
            Effect::Ask,
            "adds_secret_ref",
        ),
        (
            "adds package",
            run(
                class("ring2", "neutral", "package", false, &[], &[], &["jq"]),
                h,
                false,
                "full",
            ),
            Effect::Ask,
            "adds_package",
        ),
        // Row 9, tainted or not.
        (
            "ring 2 plain",
            run(plain2.clone(), h, false, "full"),
            Effect::Allow,
            "",
        ),
        (
            "ring 2 plain tainted",
            run(plain2, h, true, "full"),
            Effect::Allow,
            "",
        ),
    ] {
        assert_eq!(v.effect, effect, "{name}: {v:?}");
        if !want.is_empty() {
            assert!(codes(&v).contains(&want), "{name}: {v:?}");
        }
    }
    // An Ask on a change is always `always`: approving it never confirms
    // anything for the session.
    let v = run(
        class("ring2", "neutral", "tool", true, &[], &[], &[]),
        h,
        false,
        "full",
    );
    assert_eq!(v.newly_confirmed, vec![]);
}

/// Release item 46 (coordinator's ruling): a change whose stored facts say
/// it removes the base generation's default (`chat`) model route asks under
/// `auto` in a disposable posture (row 8, `removes_default_route`), and so
/// does one of which V5 could not tell (ADR 0007: never taken as "no");
/// the same change keeping the route is allowed (row 6 for a Ring 1
/// neutral change, as `models/routes.toml` is; row 9 for Ring 2). The
/// table alone says the same for an operator's change without full
/// separation, and row 3 still allows the operator's own under it.
#[test]
fn removing_the_default_route_asks() {
    use andromeda_policy::{ChangeRule, RouteRemoval, change_rows};
    let h = Principal::Harness;
    for class in [
        class("ring1", "neutral", "policy_rule", false, &[], &[], &[]),
        class("ring2", "neutral", "memory", false, &[], &[], &[]),
    ] {
        for (removal, effect) in [
            (RouteRemoval::No, Effect::Allow),
            (RouteRemoval::Yes, Effect::Ask),
            (RouteRemoval::Unknown, Effect::Ask),
        ] {
            let mut f = change_fixture(&class, h, false, "full");
            let stored = f.change.expect("the stored change");
            f.change = Some(andromeda_policy::ChangeFacts {
                removes_default_route: removal,
                ..stored
            });
            let v = f.one(change_action(&class));
            assert_eq!(v.effect, effect, "{class} {removal:?}: {v:?}");
            assert_eq!(
                codes(&v).contains(&"removes_default_route"),
                removal != RouteRemoval::No,
                "{class} {removal:?}: {v:?}"
            );
        }
    }
    let ring1: andromeda_core::ChangeClassification = serde_json::from_value(class(
        "ring1",
        "neutral",
        "model_route",
        false,
        &[],
        &[],
        &[],
    ))
    .unwrap();
    let degraded = andromeda_core::PrincipalSeparation::Degraded;
    let full = andromeda_core::PrincipalSeparation::Full;
    let always = ChangeRule::Confirm(andromeda_core::ConfirmationPolicy::Always);
    for removal in [RouteRemoval::Yes, RouteRemoval::Unknown] {
        let r = change_rows(&ring1, removal, Principal::Operator, degraded, false);
        assert_eq!(r.rule, always, "{removal:?}");
        assert_eq!(r.reasons[0].0.as_str(), "removes_default_route");
        let r = change_rows(&ring1, removal, Principal::Operator, full, false);
        assert_eq!(r.rule, ChangeRule::Allow, "row 3: {removal:?}");
    }
    let r = change_rows(
        &ring1,
        RouteRemoval::No,
        Principal::Operator,
        degraded,
        false,
    );
    assert_eq!(
        r.rule,
        ChangeRule::Confirm(andromeda_core::ConfirmationPolicy::Never)
    );
}

/// Review (#248), G-S3: row 6 (Ring 1 tighten or neutral) allows only a
/// change without row 7–8 content. A tightening Ring 1 change (a drift
/// interval) that also adds a tool with executable content, egress, a
/// secret reference and an npm package asks; so does each content alone.
#[test]
fn a_tightening_ring1_change_with_content_still_asks() {
    let h = Principal::Harness;
    let change = |kinds: &[&str],
                  executable: bool,
                  egress: &[&str],
                  secrets: &[&str],
                  packages: &[&str],
                  direction: &str| {
        json!({"ring":"ring1","direction":direction,"kinds":kinds,"executable":executable,
               "adds_egress":egress,"adds_secret_refs":secrets,"packages":packages})
    };
    let all = change(
        &["policy_rule", "tool", "package"],
        true,
        &["api.example.com"],
        &["github_token"],
        &["left-pad"],
        "tighten",
    );
    let v = change_fixture(&all, h, false, "full").one(change_action(&all));
    assert_eq!(v.effect, Effect::Ask, "{v:?}");
    assert!(codes(&v).contains(&"executable_content"), "{v:?}");
    for (class, code) in [
        (
            change(
                &["policy_rule", "tool"],
                false,
                &["api.example.com"],
                &[],
                &[],
                "tighten",
            ),
            "adds_egress",
        ),
        (
            change(
                &["policy_rule", "tool"],
                false,
                &[],
                &["github_token"],
                &[],
                "neutral",
            ),
            "adds_secret_ref",
        ),
        (
            change(
                &["policy_rule", "package"],
                false,
                &[],
                &[],
                &["left-pad"],
                "tighten",
            ),
            "adds_package",
        ),
        (
            change(&["policy_rule", "tool"], true, &[], &[], &[], "neutral"),
            "executable_content",
        ),
    ] {
        let v = change_fixture(&class, h, false, "full").one(change_action(&class));
        assert_eq!(v.effect, Effect::Ask, "{class}: {v:?}");
        assert!(codes(&v).contains(&code), "{class}: {v:?}");
    }
    // A plain tightening is still row 6.
    let plain = change(&["policy_rule"], false, &[], &[], &[], "tighten");
    let v = change_fixture(&plain, h, false, "full").one(change_action(&plain));
    assert_eq!(v.effect, Effect::Allow, "{v:?}");
}

/// Review (#240): a change is never confirmed once for the session.
/// Whatever would ask once (an `ask_mutating` mode, a `once_per_session`
/// harness grant, a `[[confirm]]` rule) asks every time, even with the
/// grant confirmed. And the rows keep their order: Ring 0 and a missing
/// grant deny even the operator's own proposal.
#[test]
fn changes_ask_every_time_and_the_rows_keep_their_order() {
    let h = Principal::Harness;
    let plain2 = class("ring2", "neutral", "memory", false, &[], &[], &[]);
    let harness_grant = |f: &Fixture| {
        f.env
            .grants
            .iter()
            .find(|g| matches!(g.resource, andromeda_core::Resource::Harness { .. }))
            .unwrap()
            .id
    };
    // The mode.
    let mut f = change_fixture(&plain2, h, false, "full");
    f.env.mode = andromeda_core::PermissionMode::AskMutating;
    f.confirmed
        .insert(rule_key("mode_ask_mutating", "harness_change", SESSION));
    f.confirmed
        .insert(grant_key(harness_grant(&f), "harness_change", SESSION));
    let v = f.one(change_action(&plain2));
    assert_eq!(v.effect, Effect::Ask, "{v:?}");
    assert!(!codes(&v).contains(&"confirmed_this_session"), "{v:?}");
    // The harness grant's own confirmation.
    let mut f = change_fixture(&plain2, h, false, "full");
    let id = harness_grant(&f);
    for g in &mut f.env.grants {
        if g.id == id {
            g.confirmation = andromeda_core::ConfirmationPolicy::OncePerSession;
        }
    }
    f.confirmed.insert(grant_key(id, "harness_change", SESSION));
    let v = f.one(change_action(&plain2));
    assert_eq!(v.effect, Effect::Ask, "{v:?}");
    assert!(!codes(&v).contains(&"confirmed_this_session"), "{v:?}");
    // A confirmation rule.
    let mut f = change_fixture(&plain2, h, false, "full");
    f.rules = rules_with(
        "schema = 1\n[[confirm]]\nid = \"changes\"\nactions = [\"harness_change\"]\npolicy = \"once_per_session\"\n",
    );
    f.confirmed
        .insert(rule_key("changes", "harness_change", SESSION));
    let v = f.one(change_action(&plain2));
    assert_eq!(v.effect, Effect::Ask, "{v:?}");
    assert!(!codes(&v).contains(&"confirmed_this_session"), "{v:?}");

    // Row 1 before row 3: not even the operator changes Ring 0.
    let ring0 = class("ring0", "neutral", "memory", false, &[], &[], &[]);
    let v = change_fixture(&ring0, Principal::Operator, false, "full").one(change_action(&ring0));
    assert_eq!((v.effect, codes(&v)[0]), (Effect::Deny, "ring0_immutable"));
    // Row 2 before row 3: the operator needs a harness grant too.
    let loosen1 = class("ring1", "loosen", "policy_rule", false, &[], &[], &[]);
    let mut f = change_fixture(&loosen1, Principal::Operator, false, "full");
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Harness { .. }));
    let v = f.one(change_action(&loosen1));
    assert_eq!(v.effect, Effect::Deny, "{v:?}");
    // Row 6 with `neutral`.
    let neutral1 = class("ring1", "neutral", "policy_rule", false, &[], &[], &[]);
    let v = change_fixture(&neutral1, h, false, "full").one(change_action(&neutral1));
    assert_eq!(v.effect, Effect::Allow, "{v:?}");
    // Row 4 before row 5: a tainted loosening asks for the taint.
    let v = change_fixture(&loosen1, h, true, "full").one(change_action(&loosen1));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Ask, vec!["tainted_session", "needs_confirmation"])
    );
    // Row 8 in a tainted session.
    let egress2 = class(
        "ring2",
        "neutral",
        "memory",
        false,
        &["api.example.com"],
        &[],
        &[],
    );
    let v = change_fixture(&egress2, h, true, "full").one(change_action(&egress2));
    assert_eq!(v.effect, Effect::Ask, "{v:?}");
    assert!(codes(&v).contains(&"adds_egress"), "{v:?}");
    // Row 3 in a tainted session: allowed, and no Ask-class reason left over.
    let v =
        change_fixture(&loosen1, Principal::Operator, true, "full").one(change_action(&loosen1));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Allow, vec!["operator_proposed"])
    );
}

#[test]
fn a_read_only_session_cannot_ask_for_anything_but_a_read() {
    let mut f = fixture();
    f.env.mode = andromeda_core::PermissionMode::ReadOnly;
    let v = f.one(net("example.org", Some(443)));
    assert_eq!((v.effect, codes(&v)[0]), (Effect::Deny, "mode_read_only"));
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Files { ref root, .. } if root.as_os_str() == "/"));
    let v = f.one(read("/opt/x"));
    assert_eq!((v.effect, codes(&v)), (Effect::Ask, vec!["grant_required"]));
}

#[test]
fn subagent_sessions_fail_closed_on_uncovered_actions() {
    let mut f = fixture();
    f.env.origin = serde_json::from_value(json!({"origin":"subagent","parent":OTHER})).unwrap();
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Files { ref root, .. } if root.as_os_str() == "/"));
    assert_eq!(codes(&f.one(read("/opt/x"))), ["no_grant"]);
}

#[test]
fn a_tainted_session_confirms_the_sensitive_actions() {
    let mut f = fixture();
    f.taint
        .record(
            serde_json::from_value(
                json!({"kind":"web","reference":"https://x","call":null,"at":now()}),
            )
            .unwrap(),
        )
        .unwrap();
    let mut full = grant(
        220,
        json!({"type":"exec","programs":"any","cwd_roots":["/workspace"],"network":"full"}),
    );
    full.source = serde_json::from_value(json!({"from":"operator"})).unwrap();
    let mut approved_net = grant(
        221,
        json!({"type":"network","host":{"match":"exact","host":"example.org"},"port":443}),
    );
    approved_net.source = serde_json::from_value(json!({"from":"operator"})).unwrap();
    f.env.grants.extend([full, approved_net]);
    let mut e = exec("curl", &[], "/workspace");
    e["network"] = json!("full");
    for action in [
        e,
        net("example.org", Some(443)),
        json!({"kind":"package_change","manager":"apt","operation":"install","packages":["git"]}),
        json!({"kind":"system_change","key":"timezone"}),
    ] {
        let v = f.one(action.clone());
        assert_eq!(v.effect, Effect::Ask, "{action}");
        assert!(codes(&v).contains(&"tainted_session"), "{action}");
    }
    // Reads, workspace writes and allowlisted egress are unaffected.
    assert_eq!(f.one(read("/workspace/a")).effect, Effect::Allow);
    assert_eq!(f.one(write("/workspace/a")).effect, Effect::Allow);
    assert_eq!(f.one(net("github.com", Some(443))).effect, Effect::Allow);
}

#[test]
fn every_spelling_of_a_denied_host_is_denied() {
    let f = fixture();
    for (host, port) in [
        ("::ffff:169.254.169.254", Some(80)),
        ("127.0.0.2", Some(7780)),
        ("0.0.0.0", Some(5757)),
        ("::", Some(7780)),
        ("::ffff:127.0.0.1", Some(7777)),
    ] {
        assert_eq!(codes(&f.one(net(host, port)))[0], "deny_rule", "{host}");
    }
}

#[test]
fn untrusted_parsing_runs_as_the_tool() {
    let mut f = fixture();
    f.env.grants.push(grant(
        230,
        json!({"type":"files","root":"/vol/lisa","access":"read"}),
    ));
    let parse = json!({"kind":"parse_untrusted_content","path":"/vol/lisa/notes.md"});
    assert_eq!(codes(&f.one(parse))[0], "deny_rule");
}

#[test]
fn the_default_write_root_is_checked_like_a_requested_one() {
    let mut f = fixture();
    f.env
        .grants
        .retain(|g| !matches!(&g.resource, andromeda_core::Resource::Files { root, .. } if root.as_os_str() == "/workspace"));
    let v = f.one(exec("ls", &[], "/workspace"));
    assert_eq!(codes(&v), ["grant_required"]);
    assert_eq!(
        serde_json::to_value(&v.approval.unwrap().0.offered_grants).unwrap(),
        json!([{"type":"files","root":"/workspace","access":"write"}])
    );
}

#[test]
fn without_egress_control_an_execution_gets_no_network() {
    let f = fixture().with_posture(posture_json("disposable", "none", &[]));
    let mut e = exec("cargo", &["fetch"], "/workspace");
    e["network"] = json!("allowlist");
    assert!(codes(&f.one(e)).contains(&"posture_violation"));
    assert_eq!(f.one(exec("ls", &[], "/workspace")).effect, Effect::Allow);
}

#[test]
fn an_empty_tool_profile_falls_back_to_the_default() {
    let mut f = fixture();
    f.tool_profile = Some("");
    let c = f.one(exec("ls", &[], "/workspace")).constraints.unwrap();
    assert_eq!(c.profile, "workspace");
}

/// T08-7: `change_rows` is T02 §4.10 rows 1 and 3–9 on their own, for a
/// change no session proposes; `evaluate` uses the same function. Row 3
/// only with full separation; otherwise the operator's change falls
/// through to the rows like anyone's; a tainted change (the kernel's drift
/// revert) asks for Ring 1 and for executable content.
#[test]
fn change_rows_are_the_ring_table_on_their_own() {
    use andromeda_core::{
        ChangeClassification, ConfirmationPolicy, Principal, PrincipalSeparation,
    };
    use andromeda_policy::{ChangeRule, ReasonCode, RouteRemoval, change_rows};
    let c = |v: Value| -> ChangeClassification { serde_json::from_value(v).unwrap() };
    let codes =
        |r: &andromeda_policy::ChangeRows| r.reasons.iter().map(|(c, _)| *c).collect::<Vec<_>>();
    let always = ChangeRule::Confirm(ConfirmationPolicy::Always);
    let never = ChangeRule::Confirm(ConfirmationPolicy::Never);
    let exec = c(class("ring2", "neutral", "tool", true, &[], &[], &[]));
    let plain = c(class("ring2", "neutral", "skill", false, &[], &[], &[]));
    let ring1 = c(class(
        "ring1",
        "tighten",
        "policy_rule",
        false,
        &[],
        &[],
        &[],
    ));
    let full = PrincipalSeparation::Full;
    let degraded = PrincipalSeparation::Degraded;
    // Row 1 comes before row 3 (#277 review): the function on its own never
    // allows a Ring 0 change, not even the operator's under full
    // separation, nor asks about one; it denies it.
    for ring0 in [
        c(class("ring0", "neutral", "memory", false, &[], &[], &[])),
        c(class(
            "ring0",
            "tighten",
            "policy_rule",
            false,
            &[],
            &[],
            &[],
        )),
    ] {
        for principal in [Principal::Operator, Principal::Harness, Principal::Kernel] {
            for separation in [full, degraded] {
                for tainted in [false, true] {
                    let r = change_rows(&ring0, RouteRemoval::No, principal, separation, tainted);
                    assert_eq!(
                        (r.rule, codes(&r)),
                        (ChangeRule::Deny, vec![ReasonCode::Ring0Immutable]),
                        "{principal:?} {separation:?} tainted={tainted}"
                    );
                }
            }
        }
    }
    // Row 3.
    let r = change_rows(&exec, RouteRemoval::No, Principal::Operator, full, true);
    assert_eq!(
        (r.rule, codes(&r)),
        (ChangeRule::Allow, vec![ReasonCode::OperatorProposed])
    );
    // Not row 3 without full separation: the operator could be anyone.
    let r = change_rows(
        &exec,
        RouteRemoval::No,
        Principal::Operator,
        degraded,
        false,
    );
    assert_eq!(r.rule, always);
    assert_eq!(codes(&r), vec![ReasonCode::ExecutableContent]);
    // Rows 4 and 7 tainted; rows 6 and 9.
    let r = change_rows(&ring1, RouteRemoval::No, Principal::Harness, full, true);
    assert_eq!(
        (r.rule, codes(&r)),
        (always, vec![ReasonCode::TaintedSession])
    );
    let r = change_rows(&exec, RouteRemoval::No, Principal::Harness, full, true);
    assert_eq!(
        codes(&r),
        vec![ReasonCode::ExecutableContent, ReasonCode::TaintedSession]
    );
    assert_eq!(
        change_rows(&ring1, RouteRemoval::No, Principal::Harness, full, false).rule,
        never
    );
    assert_eq!(
        change_rows(&plain, RouteRemoval::No, Principal::Harness, full, true).rule,
        never
    );
}
