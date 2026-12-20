use std::collections::BTreeMap;

use andromeda_core::{
    Budget, CapabilityId, ConfirmationPolicy, Envelope, Grant, PackageOp, PermissionMode, Posture,
    PostureKind, ProviderId, Resource, SessionOrigin, Usage,
};
use andromeda_policy::{
    EnvelopeRequest, GrantAllocation, ParentFacts, PathVars, RuleSet, RuleSource, TemplateError,
    envelope_spec,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::json;

const BUILTIN: &str = include_str!("../builtin/builtin.toml");
const TEMPLATES: &str = include_str!("../builtin/defaults/40-templates.toml");
const SESSION: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";
const OTHER: &str = "7979a783-3202-4c37-81e0-5504bb5f6050";

fn rules(builtin: &str, templates: &str) -> RuleSet {
    let vars = PathVars {
        andromeda_home: "/vol".into(),
        workspace: "/workspace".into(),
        lisa_home: "/vol/lisa".into(),
        aliases: vec![],
    };
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: builtin,
        },
        &[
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
        ],
        &vars,
    )
    .unwrap()
}
fn now() -> DateTime<Utc> {
    "2026-12-03T01:00:00Z".parse().unwrap()
}
fn posture(kind: PostureKind) -> Posture {
    serde_json::from_value(json!({"kind":kind,"boundary":"vm","principal_separation":"full",
      "egress_control":"enforced","sandbox_backend":"linux","sandbox_features":[],"personal_mounts":[],
      "cpu_limit_millis":null,"memory_limit_bytes":null,"degraded":[],"determined_at":now()})).unwrap()
}
fn request<'a>(
    origin: &'a SessionOrigin,
    posture: &'a Posture,
    routes: &'a [(ProviderId, Vec<String>)],
) -> EnvelopeRequest<'a> {
    EnvelopeRequest {
        origin,
        requested_mode: None,
        posture,
        parent: None,
        model_routes: routes,
        tools: &[],
        replaces: None,
        now: now(),
    }
}

fn assert_spec_golden(
    spec: &andromeda_policy::EnvelopeSpec,
    origin: &SessionOrigin,
    kind: PostureKind,
) {
    use sha2::{Digest as _, Sha256};
    let expected = match (origin, kind) {
        (SessionOrigin::Interactive | SessionOrigin::Task { .. }, PostureKind::Disposable) => {
            "78539fd06913b05aa96c8d41ff6ed2f343dbc8d914f0153beff7186edef8a301"
        }
        (SessionOrigin::Interactive | SessionOrigin::Task { .. }, PostureKind::Personal) => {
            "8859c10636d986ecc61247b21fe627dee97826ef7ed22749857348442ba51875"
        }
        (SessionOrigin::Channel { .. }, PostureKind::Disposable) => {
            "44d1fa70e62c5b7ea62221c3b0a2a1b0c6ea8cac72466d19b1ec5ee70b31c7d8"
        }
        (SessionOrigin::Channel { .. }, PostureKind::Personal) => {
            "d836382d4f2c143c21b39359bfa29743f8469731b89a149bbfe5f5d24d626153"
        }
        (SessionOrigin::Heartbeat, PostureKind::Disposable) => {
            "d4909d4a853088c143dd6e9683a146ed8617ad4d116e0e7a73197bd054640da3"
        }
        (SessionOrigin::Heartbeat, PostureKind::Personal) => {
            "738217f460f976f3c14d86dd8b804ef66b8ba53a6084be633e44ca6835caade7"
        }
        (SessionOrigin::Subagent { .. }, _) => panic!("subagents have no factory template"),
    };
    let canonical =
        andromeda_core::encoding::canonical_json::to_string(&serde_json::to_value(spec).unwrap());
    assert_eq!(
        andromeda_core::encoding::hex::encode(&Sha256::digest(canonical)),
        expected
    );
}

fn check_grants(
    spec: &andromeda_policy::EnvelopeSpec,
    origin: &SessionOrigin,
    kind: PostureKind,
    interactive: bool,
) {
    use PostureKind::{Disposable, Personal};
    let package = spec.grants.iter().find_map(|g| match &g.resource {
        Resource::Package { operations, .. } => Some(operations),
        _ => None,
    });
    assert_eq!(package.is_some(), interactive && kind == Disposable);
    if let Some(ops) = package {
        assert!(
            ops.contains(PackageOp::Install)
                && ops.contains(PackageOp::Upgrade)
                && !ops.contains(PackageOp::Remove)
        );
    }
    let mut networks = 0;
    let mut reply = false;
    for g in &spec.grants {
        match &g.resource {
            Resource::Network { .. } => {
                networks += 1;
                assert_eq!(
                    g.confirmation,
                    if interactive && kind == Personal {
                        ConfirmationPolicy::OncePerSession
                    } else {
                        ConfirmationPolicy::Never
                    }
                );
            }
            Resource::ExternalService { service, operation } => {
                assert_eq!((service.as_str(), operation.as_str()), ("ci_room", "reply"));
                reply = true;
            }
            _ => {}
        }
    }
    assert_eq!(
        networks,
        if kind == Disposable || interactive {
            14
        } else {
            0
        }
    );
    assert_eq!(reply, matches!(origin, SessionOrigin::Channel { .. }));
}
#[test]
fn all_eight_factory_templates_expand_their_own_resources_and_budgets() {
    use PermissionMode::{AskMutating, Auto, ReadOnly};
    use PostureKind::{Disposable, Personal};
    let rules = rules(BUILTIN, TEMPLATES);
    let channel = SessionOrigin::Channel {
        name: "ci_room".parse().unwrap(),
    };
    let task = SessionOrigin::Task {
        task: None,
        external_ref: Some("task-1".into()),
    };
    let routes = [("local".parse().unwrap(), vec!["small".into()])];
    let interactive = (20_000, 5_000, 100_000_000, 5_000_000, 28_800);
    let personal = (500, 200, 4_000_000, 400_000, 0);
    let channel_budget = (2_000, 500, 10_000_000, 1_000_000, 3_600);
    let heartbeat_budget = (1_000, 200, 4_000_000, 400_000, 1_800);
    for (origin, kind, mode, (uses, requests, input, output, wall), egress, grants) in [
        (
            &SessionOrigin::Interactive,
            Disposable,
            Auto,
            interactive,
            2_147_483_648,
            21,
        ),
        (&task, Disposable, Auto, interactive, 2_147_483_648, 21),
        (
            &SessionOrigin::Interactive,
            Personal,
            AskMutating,
            interactive,
            536_870_912,
            19,
        ),
        (&task, Personal, AskMutating, interactive, 536_870_912, 19),
        (&channel, Disposable, Auto, channel_budget, 268_435_456, 20),
        (&channel, Personal, ReadOnly, personal, 67_108_864, 3),
        (
            &SessionOrigin::Heartbeat,
            Disposable,
            Auto,
            heartbeat_budget,
            134_217_728,
            20,
        ),
        (
            &SessionOrigin::Heartbeat,
            Personal,
            ReadOnly,
            personal,
            67_108_864,
            3,
        ),
    ] {
        let p = posture(kind);
        let req = request(origin, &p, &routes);
        let spec = envelope_spec(&rules, &req).unwrap();
        assert_eq!(spec.mode, mode);
        assert_eq!(
            spec.budget,
            Budget {
                uses: Some(uses),
                requests: Some(requests),
                tokens_in: Some(input),
                tokens_out: Some(output),
                wall_seconds: Some(wall),
                egress_bytes: Some(egress),
                ..Budget::default()
            }
        );
        assert_eq!(spec.grants.len(), grants);
        let interactive = matches!(
            origin,
            SessionOrigin::Interactive | SessionOrigin::Task { .. }
        );
        assert_eq!(
            spec.expires_at,
            now() + TimeDelta::hours(if interactive { 12 } else { 1 })
        );
        check_grants(&spec, origin, kind, interactive);
        assert_spec_golden(&spec, origin, kind);
        let strict = EnvelopeRequest {
            requested_mode: Some(ReadOnly),
            ..req
        };
        assert_eq!(envelope_spec(&rules, &strict).unwrap().mode, ReadOnly);
    }
}

#[test]
fn derived_models_never_create_a_route_and_expansion_obeys_ceilings() {
    let p = posture(PostureKind::Disposable);
    let mode = SessionOrigin::Interactive;
    let routes = [
        (
            "local".parse().unwrap(),
            vec!["small".into(), "family-*".into()],
        ),
        ("local".parse().unwrap(), vec!["small".into()]),
    ];
    let req = request(&mode, &p, &routes);
    let spec = envelope_spec(&rules(BUILTIN, TEMPLATES), &req).unwrap();
    let models: Vec<_> = spec
        .grants
        .iter()
        .filter_map(|g| {
            if let Resource::Model { models, .. } = &g.resource {
                Some(models.clone())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        models,
        vec![vec!["family-*".to_owned(), "small".to_owned()]]
    );
    let no_routes = request(&mode, &p, &[]);
    let spec = envelope_spec(&rules(BUILTIN, TEMPLATES), &no_routes).unwrap();
    assert!(
        !spec
            .grants
            .iter()
            .any(|g| matches!(g.resource, Resource::Model { .. }))
    );
    let bad = [("local".parse().unwrap(), vec!["foo*bar".into()])];
    assert_eq!(
        envelope_spec(&rules(BUILTIN, TEMPLATES), &request(&mode, &p, &bad)),
        Err(TemplateError::InvalidModelRoute)
    );
    let limited = BUILTIN.replace("max_grants           = 256", "max_grants           = 1");
    assert_ne!(limited, BUILTIN);
    assert_eq!(
        envelope_spec(&rules(&limited, TEMPLATES), &req),
        Err(TemplateError::TooManyGrants)
    );
    assert_eq!(
        envelope_spec(&rules(BUILTIN, "schema=1"), &req),
        Err(TemplateError::NoTemplate)
    );
}

fn grant(r: &serde_json::Value) -> Grant {
    serde_json::from_value(json!({"id":SESSION,"resource":r,"issued_to":"harness","session":SESSION,
      "issued_at":"2026-12-03T00:00:00Z","expires_at":"2026-12-03T01:05:00Z","confirmation":"always",
      "budget":null,"source":{"from":"generation","generation":1},"signature":{"key_id":"fixture","sig":"00".repeat(64)}})).unwrap()
}
fn parent_env(p: &Posture) -> Envelope {
    let grants = [
        grant(&json!({"type":"model","provider":"local","models":["family-*","exact"]})),
        grant(
            &json!({"type":"harness","max_ring":"ring2","kinds":["memory"],"allow_executable":false}),
        ),
        grant(&json!({"type":"package","manager":"apt","operations":["install"],"names":["git"]})),
        grant(&json!({"type":"model","provider":"removed","models":["*"]})),
    ];
    serde_json::from_value(json!({"id":OTHER,"session":SESSION,"issued_to":"harness","generation":1,"mode":"ask_mutating",
      "origin":{"origin":"interactive"},"grants":grants,"budget":{},"posture_digest":p.digest().unwrap(),
      "issued_at":"2026-12-03T00:00:00Z","expires_at":"2026-12-03T02:00:00Z",
      "signature":{"key_id":"fixture","sig":"00".repeat(64)}})).unwrap()
}

#[test]
fn child_follows_the_verified_parent_scope_and_borrows_finite_allowances() {
    let p = posture(PostureKind::Disposable);
    let origin = SessionOrigin::Subagent {
        parent: SESSION.parse().unwrap(),
    };
    let r = rules(BUILTIN, TEMPLATES);
    let routes = [(
        "local".parse().unwrap(),
        vec!["family-small".into(), "new".into()],
    )];
    let usage = Usage::default();
    let grant_usage = BTreeMap::new();
    let cap = Budget::default();
    let issue = |source: &Envelope, depth| {
        // T03 verifies the parent and all grants on load. Exercise the same
        // handoff using real issuer signatures over every test variant.
        let key = andromeda_core::SigningKey::from_bytes(&[42; 32]);
        let mut ring = andromeda_core::Keyring::new();
        ring.insert(key.verifying_key());
        let mut env = source.clone();
        for grant in &mut env.grants {
            grant.signature = andromeda_core::sign(&key, grant).unwrap();
            assert!(andromeda_core::verify(&ring, grant, &grant.signature).is_verified());
        }
        env.signature = andromeda_core::sign(&key, &env).unwrap();
        assert!(andromeda_core::verify(&ring, &env, &env.signature).is_verified());
        let facts = ParentFacts {
            envelope: &env,
            usage: &usage,
            grant_usage: &grant_usage,
            template_budget: &cap,
            generation: andromeda_core::GenerationId::new(1).unwrap(),
            depth,
        };
        envelope_spec(
            &r,
            &EnvelopeRequest {
                parent: Some(facts),
                requested_mode: Some(PermissionMode::Auto),
                ..request(&origin, &p, &routes)
            },
        )
    };
    let mut env = parent_env(&p);
    let child = issue(&env, 3).unwrap();
    assert_eq!(child.mode, PermissionMode::AskMutating);
    assert_eq!(child.expires_at, now() + TimeDelta::minutes(5));
    assert_eq!(child.grants.len(), 1);
    assert_eq!(child.grants[0].confirmation, ConfirmationPolicy::Always);
    assert!(
        matches!(&child.grants[0].resource,Resource::Model{models,..} if models==&["family-small"])
    );
    assert_eq!(child.allocation, Usage::default());
    assert_eq!(child.grants[0].allocated_from, None);
    assert_eq!(issue(&env, 4), Err(TemplateError::TooDeep));
    // Q14 (b): a finite parent budget is lent, half of what is left, not refused.
    env.budget.tokens_out = Some(100);
    let lent = issue(&env, 0).unwrap();
    assert_eq!(lent.budget.tokens_out, Some(50));
    assert_eq!(lent.allocation.tokens_out, 50);
    env.budget = Budget::default();
    // A parent grant with one use left cannot be spent twice: its copy gets none of it.
    env.grants[0].budget = Some(Box::new(Budget {
        uses: Some(1),
        ..Budget::default()
    }));
    let lent = issue(&env, 0).unwrap();
    assert_eq!(lent.grants[0].budget.as_ref().unwrap().uses, Some(0));
    assert_eq!(
        lent.grants[0].allocated_from,
        Some(GrantAllocation {
            parent: env.grants[0].id,
            usage: Usage::default(),
        })
    );
    env.grants[0].session = Some(OTHER.parse().unwrap());
    assert_eq!(issue(&env, 0).unwrap().grants, vec![]);
    let mut external =
        grant(&json!({"type":"network","host":{"match":"exact","host":"example.org"},"port":443}));
    external.source = andromeda_core::GrantSource::Operator;
    external.confirmation = ConfirmationPolicy::Never;
    env.grants.push(external);
    assert_eq!(
        issue(&env, 0).unwrap().grants[0].confirmation,
        ConfirmationPolicy::Always
    );
    env.session = OTHER.parse().unwrap();
    assert_eq!(issue(&env, 0), Err(TemplateError::InvalidParent));
}

#[test]
fn stricter_egress_confirmation_and_posture_exec_ceiling_survive_expansion() {
    let p = posture(PostureKind::Personal);
    let base = BUILTIN.replace(r#"personal = "allowlist""#, r#"personal = "gateway_only""#);
    let rules = rules(
        &base,
        &TEMPLATES
            .replace("exec_gateway_only", "exec_workspace_personal")
            .replace(r#"network="gateway_only""#, r#"network="full""#),
    );
    let spec = envelope_spec(&rules, &request(&SessionOrigin::Interactive, &p, &[])).unwrap();
    assert!(spec.grants.iter().any(|g| matches!(
        g.resource,
        Resource::Exec {
            network: andromeda_core::NetworkNeed::GatewayOnly,
            ..
        }
    )));
}

#[test]
fn every_budget_dimension_is_saturated_then_halved_without_overflow() {
    let limits = Budget {
        uses: Some(3),
        requests: Some(10),
        tokens_in: Some(1),
        tokens_out: Some(11),
        cost_usd_micros: Some(u64::MAX),
        wall_seconds: Some(8),
        cpu_seconds: None,
        egress_bytes: Some(8),
    };
    let usage = Usage {
        uses: 2,
        requests: 11,
        tokens_in: 1,
        tokens_out: 2,
        cost_usd_micros: 0,
        wall_seconds: 3,
        cpu_seconds: u64::MAX,
        egress_bytes: 7,
    };
    assert_eq!(
        limits.half_remaining(&usage),
        Budget {
            uses: Some(0),
            requests: Some(0),
            tokens_in: Some(0),
            tokens_out: Some(4),
            cost_usd_micros: Some(u64::MAX / 2),
            wall_seconds: Some(2),
            cpu_seconds: None,
            egress_bytes: Some(0)
        }
    );
}

#[test]
fn named_model_budget_and_stronger_egress_confirmation_are_preserved() {
    let text = TEMPLATES
        .replacen(
            "schema = 1",
            r#"
schema = 1
[[egress]]
id = "extra"
hosts = [".example.org"]
confirmation = "always"
[grant_set.narrow_models]
resources = [{type="model", provider="local", models=["family-*","exact"]}]
budget = {requests=2}
"#,
            1,
        )
        .replace(r#""@models""#, r#""narrow_models""#);
    let p = posture(PostureKind::Personal);
    let routes = [(
        "local".parse().unwrap(),
        vec!["family-small".into(), "new".into()],
    )];
    let spec = envelope_spec(
        &rules(BUILTIN, &text),
        &request(&SessionOrigin::Interactive, &p, &routes),
    )
    .unwrap();
    assert!(spec.grants.iter().any(|g|
        matches!(&g.resource,Resource::Network{host,port:None} if host.covers(None,"sub.example.org",Some(8080)))
        && g.confirmation == ConfirmationPolicy::Always));
    assert!(spec.grants.iter().any(
        |g| matches!(&g.resource,Resource::Model{models,..} if models == &["family-small"])
            && g.budget.as_ref().and_then(|b| b.requests) == Some(2)
    ));
}

/// Sign an unsigned specification into the envelope that T04 would issue.
fn issue_from_spec(
    spec: &andromeda_policy::EnvelopeSpec,
    origin: &SessionOrigin,
    p: &Posture,
) -> Envelope {
    let key = andromeda_core::SigningKey::from_bytes(&[7; 32]);
    let grants: Vec<_> = spec
        .grants
        .iter()
        .enumerate()
        .map(|(i, g)| {
            let mut grant: Grant = serde_json::from_value(json!({
                "id": format!("7979a783-3202-4c37-81e0-{i:012x}"),
                "resource": g.resource, "issued_to": "harness", "session": SESSION,
                "issued_at": now() - TimeDelta::minutes(1), "expires_at": null,
                "confirmation": g.confirmation, "budget": g.budget,
                "source": {"from":"generation","generation":1},
                "signature": {"key_id":"fixture","sig":"00".repeat(64)}}))
            .unwrap();
            grant.signature = andromeda_core::sign(&key, &grant).unwrap();
            grant
        })
        .collect();
    let mut env: Envelope = serde_json::from_value(json!({
        "id": OTHER, "session": SESSION, "issued_to": "harness", "generation": 1,
        "mode": spec.mode, "origin": origin, "grants": grants, "budget": spec.budget,
        "posture_digest": p.digest().unwrap(), "issued_at": now() - TimeDelta::minutes(1),
        "expires_at": spec.expires_at,
        "signature": {"key_id":"fixture","sig":"00".repeat(64)}}))
    .unwrap();
    env.signature = andromeda_core::sign(&key, &env).unwrap();
    env
}

/// What T03 knows about a parent's spending when it asks for a child.
#[derive(Default)]
struct Spent {
    usage: Usage,
    grants: BTreeMap<CapabilityId, Usage>,
    template_budget: Budget,
}

fn child_of(
    rules: &RuleSet,
    parent: &Envelope,
    p: &Posture,
    routes: &[(ProviderId, Vec<String>)],
    requested_mode: Option<PermissionMode>,
) -> Result<andromeda_policy::EnvelopeSpec, TemplateError> {
    child_after(rules, parent, p, routes, requested_mode, &Spent::default())
}

fn child_after(
    rules: &RuleSet,
    parent: &Envelope,
    p: &Posture,
    routes: &[(ProviderId, Vec<String>)],
    requested_mode: Option<PermissionMode>,
    spent: &Spent,
) -> Result<andromeda_policy::EnvelopeSpec, TemplateError> {
    let origin = SessionOrigin::Subagent {
        parent: parent.session,
    };
    envelope_spec(
        rules,
        &EnvelopeRequest {
            origin: &origin,
            requested_mode,
            posture: p,
            parent: Some(ParentFacts {
                envelope: parent,
                usage: &spent.usage,
                grant_usage: &spent.grants,
                template_budget: &spent.template_budget,
                generation: andromeda_core::GenerationId::new(1).unwrap(),
                depth: 0,
            }),
            model_routes: routes,
            tools: &[],
            replaces: None,
            now: now(),
        },
    )
}

/// `budget` where `parent` is finite, zero elsewhere, compared dimension by dimension.
fn lent_where_finite(budget: &Budget, parent: &Budget) -> serde_json::Value {
    let budget = serde_json::to_value(budget).unwrap();
    let parent = serde_json::to_value(parent).unwrap();
    parent
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| {
            let held = if v.is_null() {
                json!(0)
            } else {
                budget[k].clone()
            };
            (k.clone(), held)
        })
        .collect()
}

/// Every factory template carries a finite session budget. With Q14 (b) a
/// factory-issued session can spawn a subagent, on half of what it has left
/// in each finite dimension, held from it (G-A2).
#[test]
fn every_factory_issued_parent_lends_a_child_half_of_its_budget() {
    let rules = rules(BUILTIN, TEMPLATES);
    let routes = [("local".parse().unwrap(), vec!["small".into()])];
    let channel = SessionOrigin::Channel {
        name: "ci_room".parse().unwrap(),
    };
    let task = SessionOrigin::Task {
        task: None,
        external_ref: Some("task-1".into()),
    };
    let mut checked = 0;
    for origin in [
        &SessionOrigin::Interactive,
        &task,
        &channel,
        &SessionOrigin::Heartbeat,
    ] {
        for kind in [PostureKind::Disposable, PostureKind::Personal] {
            let p = posture(kind);
            let spec = envelope_spec(&rules, &request(origin, &p, &routes)).unwrap();
            assert_ne!(spec.budget, Budget::default());
            let parent = issue_from_spec(&spec, origin, &p);
            for mode in [None, Some(PermissionMode::ReadOnly)] {
                let child = child_of(&rules, &parent, &p, &routes, mode).unwrap();
                assert_eq!(
                    child.budget,
                    spec.budget.half_remaining(&Usage::default()),
                    "{origin:?} {kind:?}"
                );
                assert_eq!(
                    serde_json::to_value(&child.allocation).unwrap(),
                    lent_where_finite(&child.budget, &spec.budget),
                    "{origin:?} {kind:?}"
                );
                for (copy, original) in child.grants.iter().map(|c| {
                    let original = parent
                        .grants
                        .iter()
                        .find(|g| Some(g.id) == c.allocated_from.as_ref().map(|a| a.parent));
                    (c, original)
                }) {
                    let lent = copy.budget.as_ref().filter(|b| **b != Budget::default());
                    assert_eq!(lent.is_some(), original.is_some(), "{origin:?} {kind:?}");
                    if let (Some(lent), Some(original)) = (lent, original) {
                        let own = original.budget.as_ref().unwrap();
                        assert_eq!(lent, &own.half_remaining(&Usage::default()));
                        assert_eq!(
                            serde_json::to_value(&copy.allocated_from.as_ref().unwrap().usage)
                                .unwrap(),
                            lent_where_finite(lent, own)
                        );
                    }
                }
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 8);
}

#[test]
fn a_parent_is_refused_unless_it_is_current_live_and_for_the_named_session() {
    let p = posture(PostureKind::Disposable);
    let rules = rules(BUILTIN, TEMPLATES);
    let base = parent_env(&p);
    assert!(child_of(&rules, &base, &p, &[], None).is_ok());

    // A subagent request without parent facts, and parent facts on a root origin.
    let sub = SessionOrigin::Subagent {
        parent: base.session,
    };
    assert_eq!(
        envelope_spec(&rules, &request(&sub, &p, &[])),
        Err(TemplateError::InvalidParent)
    );
    let usage = Usage::default();
    let grant_usage = BTreeMap::new();
    let cap = Budget::default();
    let rooted = EnvelopeRequest {
        parent: Some(ParentFacts {
            envelope: &base,
            usage: &usage,
            grant_usage: &grant_usage,
            template_budget: &cap,
            generation: andromeda_core::GenerationId::new(1).unwrap(),
            depth: 0,
        }),
        ..request(&SessionOrigin::Interactive, &p, &[])
    };
    assert_eq!(
        envelope_spec(&rules, &rooted),
        Err(TemplateError::InvalidParent)
    );

    let mut stale = base.clone();
    stale.generation = andromeda_core::GenerationId::new(2).unwrap();
    let mut expired = base.clone();
    expired.expires_at = now();
    let mut future = base.clone();
    future.issued_at = now() + TimeDelta::seconds(1);
    let mut moved = base.clone();
    moved.posture_digest = posture(PostureKind::Personal).digest().unwrap();
    let mut wrong_principal = base.clone();
    wrong_principal.issued_to = andromeda_core::Principal::Tool;
    for (name, env) in [
        ("generation", stale),
        ("expired", expired),
        ("not yet valid", future),
        ("posture", moved),
        ("principal", wrong_principal),
    ] {
        assert_eq!(
            child_of(&rules, &env, &p, &[], None),
            Err(TemplateError::InvalidParent),
            "{name}"
        );
    }
}

#[test]
fn child_grants_are_a_narrowed_subset_of_live_parent_grants() {
    let p = posture(PostureKind::Disposable);
    let rules = rules(BUILTIN, TEMPLATES);
    let routes = [("local".parse().unwrap(), vec!["family-*".into()])];
    let mut env = parent_env(&p);
    let mut files = grant(&json!({"type":"files","root":"/workspace","access":"read_write"}));
    files.confirmation = ConfirmationPolicy::Never;
    let mut expired = files.clone();
    expired.expires_at = Some(now());
    let mut operator_only = files.clone();
    operator_only.issued_to = andromeda_core::Principal::Operator;
    let mut old_generation = files.clone();
    old_generation.source = andromeda_core::GrantSource::Generation {
        generation: andromeda_core::GenerationId::new(2).unwrap(),
    };
    // Dropped resources may carry finite budgets: nothing of them is delegated.
    let mut harness = grant(
        &json!({"type":"harness","max_ring":"ring1","kinds":["tool"],"allow_executable":true}),
    );
    harness.budget = Some(Box::new(Budget {
        uses: Some(1),
        ..Budget::default()
    }));
    let exec =
        grant(&json!({"type":"exec","programs":"any","cwd_roots":["/workspace"],"network":"full"}));
    env.grants.extend([
        files.clone(),
        expired,
        operator_only,
        old_generation,
        harness,
        exec,
    ]);

    let child = child_of(&rules, &env, &p, &routes, None).unwrap();
    let kept: Vec<_> = child.grants.iter().map(|g| &g.resource).collect();
    assert_eq!(kept.len(), 3, "{kept:?}");
    assert!(matches!(kept[0], Resource::Model { models, .. } if models == &["family-*"]));
    assert_eq!(kept[1], &files.resource);
    assert!(matches!(
        kept[2],
        Resource::Exec {
            network: andromeda_core::NetworkNeed::Full,
            ..
        }
    ));
    for g in &child.grants {
        let parent = env
            .grants
            .iter()
            .find(|p| {
                std::mem::discriminant(&p.resource) == std::mem::discriminant(&g.resource)
                    && (p.resource == g.resource || matches!(p.resource, Resource::Model { .. }))
            })
            .unwrap();
        assert_eq!(
            ConfirmationPolicy::stricter(parent.confirmation, g.confirmation),
            g.confirmation,
            "a child grant must not need less confirmation than its parent"
        );
    }

    // A personal posture narrows the inherited exec network to its ceiling, and
    // the child mode stays within both the parent and the posture.
    let personal = posture(PostureKind::Personal);
    let mut env = parent_env(&personal);
    env.mode = PermissionMode::Auto;
    env.grants.push(grant(
        &json!({"type":"exec","programs":"any","cwd_roots":["/workspace"],"network":"full"}),
    ));
    let child = child_of(&rules, &env, &personal, &routes, Some(PermissionMode::Auto)).unwrap();
    assert_eq!(child.mode, PermissionMode::AskMutating);
    assert!(child.grants.iter().any(|g| matches!(
        g.resource,
        Resource::Exec {
            network: andromeda_core::NetworkNeed::Allowlist,
            ..
        }
    )));
}

/// Q14 (b): a child never gets more than half of what its parent has left in
/// a finite dimension, its parent template caps it further, and only what is
/// taken from a finite parent budget is held from the parent.
#[test]
fn a_child_borrows_at_most_half_of_what_its_parent_has_left() {
    let p = posture(PostureKind::Disposable);
    let rules = rules(BUILTIN, TEMPLATES);
    let mut parent = parent_env(&p);
    parent.budget = Budget {
        tokens_out: Some(100),
        cost_usd_micros: Some(1000),
        ..Budget::default()
    };
    let ten_uses = CapabilityId::new();
    parent.grants[0].id = ten_uses;
    parent.grants[0].budget = Some(Box::new(Budget {
        uses: Some(10),
        egress_bytes: Some(4096),
        ..Budget::default()
    }));
    let spent = Spent {
        // What the parent used, counting what earlier children still hold.
        usage: Usage {
            tokens_out: 40,
            cost_usd_micros: 5000,
            ..Usage::default()
        },
        grants: BTreeMap::from([(
            ten_uses,
            Usage {
                uses: 3,
                ..Usage::default()
            },
        )]),
        template_budget: Budget {
            tokens_out: Some(1000),
            wall_seconds: Some(60),
            ..Budget::default()
        },
    };
    let routes = [("local".parse().unwrap(), vec!["exact".into()])];
    let child = child_after(&rules, &parent, &p, &routes, None, &spent).unwrap();
    assert_eq!(
        child.budget,
        Budget {
            tokens_out: Some(30),
            // Overspent: nothing is left to lend.
            cost_usd_micros: Some(0),
            // Unlimited for the parent, capped by its template, held from nobody.
            wall_seconds: Some(60),
            ..Budget::default()
        }
    );
    assert_eq!(
        child.allocation,
        Usage {
            tokens_out: 30,
            ..Usage::default()
        }
    );
    let copy = &child.grants[0];
    assert_eq!(
        copy.budget,
        Some(Budget {
            uses: Some(3),
            egress_bytes: Some(2048),
            ..Budget::default()
        })
    );
    assert_eq!(
        copy.allocated_from,
        Some(GrantAllocation {
            parent: ten_uses,
            usage: Usage {
                uses: 3,
                egress_bytes: 2048,
                ..Usage::default()
            },
        })
    );

    // A smaller template caps the child below half of what is left.
    let capped = Spent {
        template_budget: Budget {
            tokens_out: Some(20),
            ..Budget::default()
        },
        ..spent
    };
    let child = child_after(&rules, &parent, &p, &routes, None, &capped).unwrap();
    assert_eq!(child.budget.tokens_out, Some(20));
    assert_eq!(child.allocation.tokens_out, 20);

    // A grant whose budget limits nothing is copied as is and lends nothing.
    parent.grants[0].budget = Some(Box::default());
    let child = child_after(&rules, &parent, &p, &routes, None, &capped).unwrap();
    assert_eq!(child.grants[0].budget, Some(Budget::default()));
    assert_eq!(child.grants[0].allocated_from, None);
}

// ---- T02-15: the generation's tools in the envelope (T02 §4.5) ----

const TOOL: &str = "/vol/harness/tools/weather/bin/run";
const NET_TOOL: &str = "/vol/harness/tools/fetcher/fetch";

fn tool(
    program: &str,
    network: andromeda_core::NetworkNeed,
    secrets: bool,
) -> andromeda_policy::ToolExec {
    andromeda_policy::ToolExec {
        name: program.split('/').nth(4).unwrap().to_owned(),
        program: program.into(),
        network,
        requires_secrets: secrets,
    }
}

fn tools() -> Vec<andromeda_policy::ToolExec> {
    use andromeda_core::NetworkNeed;
    vec![
        tool(TOOL, NetworkNeed::None, false),
        tool(NET_TOOL, NetworkNeed::Allowlist, false),
        tool("/vol/harness/tools/vault/run", NetworkNeed::None, true),
    ]
}

/// The spec for `origin` × `kind` with `tools`.
fn with_tools(
    origin: &SessionOrigin,
    kind: PostureKind,
    tools: &[andromeda_policy::ToolExec],
) -> andromeda_policy::EnvelopeSpec {
    let p = posture(kind);
    envelope_spec(
        &rules(BUILTIN, TEMPLATES),
        &EnvelopeRequest {
            tools,
            ..request(origin, &p, &[])
        },
    )
    .unwrap()
}

/// What `tools` added to the spec: the grants past the template's own.
fn added(origin: &SessionOrigin, kind: PostureKind) -> Vec<andromeda_policy::GrantSpec> {
    let base = with_tools(origin, kind, &[]).grants;
    let all = with_tools(origin, kind, &tools()).grants;
    assert_eq!(
        all[..base.len()],
        base[..],
        "the template's grants come first, unchanged"
    );
    all[base.len()..].to_vec()
}

fn signed_grant(resource: &Resource) -> Grant {
    serde_json::from_value(json!({
        "id": SESSION, "issued_to": "harness", "session": SESSION,
        "issued_at": "2026-01-01T00:00:00Z", "expires_at": null, "confirmation": "never",
        "budget": null, "source": {"from":"generation", "generation":1},
        "signature": {"key_id":"0102030405060708", "sig":"ab".repeat(64)},
        "resource": resource,
    }))
    .unwrap()
}

fn runs(grant: &Grant, program: &str, network: &str) -> bool {
    let action: andromeda_core::Action = serde_json::from_value(json!({
        "kind":"execute","program":program,"args":[],"env":{"mode":"minimal"},
        "cwd":"/workspace/src","network":network,"write_roots":[],
        "limits":{"wall_seconds":30,"output_bytes":8192}}))
    .unwrap();
    grant.covers(&action) == andromeda_core::Coverage::Covered
}

/// T02 §4.5: an exposed command tool gets one `Exec` grant for exactly its
/// program (no prefix, no sibling, no `..` way round), in the workspace, at
/// its network level, with the template grant's confirmation; a tool that
/// needs secrets gets none.
#[test]
fn a_tool_grant_covers_exactly_its_program() {
    use andromeda_core::{NetworkNeed, ProgramSelector};
    let added = added(&SessionOrigin::Interactive, PostureKind::Disposable);
    assert_eq!(added.len(), 2, "the secrets tool gets none: {added:?}");
    let resources: Vec<&Resource> = added.iter().map(|g| &g.resource).collect();
    assert_eq!(
        resources,
        [
            &Resource::Exec {
                programs: ProgramSelector::List(vec![TOOL.into()]),
                cwd_roots: vec!["/workspace".into()],
                network: NetworkNeed::None,
            },
            &Resource::Exec {
                programs: ProgramSelector::List(vec![NET_TOOL.into()]),
                cwd_roots: vec!["/workspace".into()],
                network: NetworkNeed::Allowlist,
            },
        ]
    );
    assert!(
        added
            .iter()
            .all(|g| g.confirmation == ConfirmationPolicy::Never)
    );
    let weather = signed_grant(&added[0].resource);
    assert!(runs(&weather, TOOL, "none"));
    for other in [
        "/vol/harness/tools/weather/bin/ru",
        "/vol/harness/tools/weather/bin/run2",
        "/vol/harness/tools/weather/bin/other",
        "/vol/harness/tools/x/../weather/bin/run",
        "/vol/harness/tools/weather/bin",
        "/vol/harness/tools/weather/bin/run/x",
    ] {
        assert!(!runs(&weather, other, "none"), "{other}");
    }
    assert!(
        !runs(&weather, TOOL, "allowlist"),
        "not above its network level"
    );
}

/// T02 §4.5: no tool grant where the template grants no `Exec` (channel ×
/// personal), nor where its `Exec` is below the tool's network level
/// (interactive × personal: `gateway_only` under `allowlist`).
#[test]
fn no_tool_grant_beyond_what_the_template_grants() {
    use andromeda_core::ProgramSelector;
    let channel = SessionOrigin::Channel {
        name: "telegram".parse().unwrap(),
    };
    assert_eq!(added(&channel, PostureKind::Personal), []);
    let personal = added(&SessionOrigin::Interactive, PostureKind::Personal);
    let programs: Vec<&ProgramSelector> = personal
        .iter()
        .filter_map(|g| match &g.resource {
            Resource::Exec { programs, .. } => Some(programs),
            _ => None,
        })
        .collect();
    assert_eq!(
        programs,
        [&ProgramSelector::List(vec![TOOL.into()])],
        "the network tool gets none here"
    );
}

/// T02 §4.5: nothing but `Exec` is ever added for a tool: no `Files`,
/// `Network` or `Secret` grant, under any template.
#[test]
fn tools_add_nothing_but_exec() {
    for origin in [
        SessionOrigin::Interactive,
        SessionOrigin::Heartbeat,
        SessionOrigin::Channel {
            name: "telegram".parse().unwrap(),
        },
    ] {
        for kind in [PostureKind::Disposable, PostureKind::Personal] {
            for g in added(&origin, kind) {
                assert!(
                    matches!(g.resource, Resource::Exec { .. }),
                    "{origin:?} {kind:?}: {g:?}"
                );
            }
        }
    }
}

/// The interactive × disposable template with its `exec_workspace` set
/// replaced by `exec` (the grant set's TOML body).
fn interactive_with_exec(exec: &str) -> andromeda_policy::EnvelopeSpec {
    let old = "[grant_set.exec_workspace]\nresources = [{type=\"exec\", programs=\"any\", cwd_roots=[\"${workspace}\", \"/tmp\"], network=\"allowlist\"}]\n";
    assert!(TEMPLATES.contains(old));
    let templates = TEMPLATES.replace(old, &format!("[grant_set.exec_workspace]\n{exec}\n"));
    let p = posture(PostureKind::Disposable);
    let tools = tools();
    envelope_spec(
        &rules(BUILTIN, &templates),
        &EnvelopeRequest {
            tools: &tools,
            ..request(&SessionOrigin::Interactive, &p, &[])
        },
    )
    .unwrap()
}

fn tool_grants(spec: &andromeda_policy::EnvelopeSpec) -> Vec<&andromeda_policy::GrantSpec> {
    spec.grants
        .iter()
        .filter(|g| {
            matches!(&g.resource, Resource::Exec { programs: andromeda_core::ProgramSelector::List(l), .. }
                if l.iter().any(|p| p.starts_with("/vol/harness/tools/")))
        })
        .collect()
}

/// T02 §4.5 (corrected by the T02 owner, #382): the template's `Exec`
/// grant must have the workspace inside its `cwd_roots` (not only `/tmp`),
/// but its `programs` need not name the tool: under a template that lists
/// only `/usr/bin/git` each tool gets one grant for exactly its own path,
/// which covers neither `/usr/bin/curl` nor a sibling of that path. The
/// tool grant takes the template grant's confirmation.
#[test]
fn a_tool_grant_stays_inside_the_templates_exec_grant() {
    let tmp_only = interactive_with_exec(
        r#"resources = [{type="exec", programs="any", cwd_roots=["/tmp"], network="allowlist"}]"#,
    );
    assert_eq!(
        tool_grants(&tmp_only),
        Vec::<&andromeda_policy::GrantSpec>::new()
    );
    let git_only = interactive_with_exec(
        r#"resources = [{type="exec", programs={list=["/usr/bin/git"]}, cwd_roots=["${workspace}"], network="allowlist"}]"#,
    );
    let granted = tool_grants(&git_only);
    let programs: Vec<&andromeda_core::ProgramSelector> = granted
        .iter()
        .filter_map(|g| match &g.resource {
            Resource::Exec { programs, .. } => Some(programs),
            _ => None,
        })
        .collect();
    assert_eq!(
        programs,
        [
            &andromeda_core::ProgramSelector::List(vec![TOOL.into()]),
            &andromeda_core::ProgramSelector::List(vec![NET_TOOL.into()]),
        ],
        "exactly the tools' own paths, not the template's list"
    );
    for g in &granted {
        let g = signed_grant(&g.resource);
        for other in [
            "/usr/bin/curl",
            "/usr/bin/git",
            "/vol/harness/tools/weather/bin/other",
            "/vol/harness/tools/fetcher/other",
        ] {
            assert!(!runs(&g, other, "none"), "{other}");
        }
    }
    let always = interactive_with_exec(
        "resources = [{type=\"exec\", programs=\"any\", cwd_roots=[\"${workspace}\"], network=\"allowlist\"}]\nconfirmation = \"always\"",
    );
    let granted = tool_grants(&always);
    assert_eq!(granted.len(), 2);
    assert!(
        granted
            .iter()
            .all(|g| g.confirmation == ConfirmationPolicy::Always),
        "{granted:?}"
    );
}

/// #386 review: a tool grant carries no budget, so it is never made under a
/// budgeted template `Exec` grant (it would outlast that budget); an
/// unbudgeted one gives it. A subagent of a session under the budgeted
/// template gains none either: a child copies its parent's grants and never
/// looks at the tools.
#[test]
fn no_tool_grant_under_a_budgeted_exec_grant_nor_in_a_subagent() {
    let budgeted_set = r#"resources = [{type="exec", programs="any", cwd_roots=["${workspace}"], network="allowlist"}]
budget = { uses = 20 }"#;
    let budgeted = interactive_with_exec(budgeted_set);
    assert_eq!(
        tool_grants(&budgeted),
        Vec::<&andromeda_policy::GrantSpec>::new()
    );
    assert!(
        budgeted
            .grants
            .iter()
            .any(|g| matches!(g.resource, Resource::Exec { .. })
                && g.budget.as_ref().is_some_and(|b| b.uses == Some(20))),
        "the template's own grant keeps its budget"
    );
    let unbudgeted = interactive_with_exec(
        r#"resources = [{type="exec", programs="any", cwd_roots=["${workspace}"], network="allowlist"}]"#,
    );
    assert_eq!(tool_grants(&unbudgeted).len(), 2);

    let p = posture(PostureKind::Disposable);
    let parent = issue_from_spec(&budgeted, &SessionOrigin::Interactive, &p);
    let old = "[grant_set.exec_workspace]\nresources = [{type=\"exec\", programs=\"any\", cwd_roots=[\"${workspace}\", \"/tmp\"], network=\"allowlist\"}]\n";
    let rules = rules(
        BUILTIN,
        &TEMPLATES.replace(
            old,
            &format!("[grant_set.exec_workspace]\n{budgeted_set}\n"),
        ),
    );
    let tools = tools();
    let (usage, grant_usage, cap) = (Usage::default(), BTreeMap::new(), Budget::default());
    let child_of = |rules: &RuleSet, parent: &Envelope| {
        envelope_spec(
            rules,
            &EnvelopeRequest {
                origin: &SessionOrigin::Subagent {
                    parent: parent.session,
                },
                parent: Some(ParentFacts {
                    envelope: parent,
                    usage: &usage,
                    grant_usage: &grant_usage,
                    template_budget: &cap,
                    generation: andromeda_core::GenerationId::new(1).unwrap(),
                    depth: 0,
                }),
                tools: &tools,
                ..request(&SessionOrigin::Interactive, &p, &[])
            },
        )
        .unwrap()
    };
    assert_eq!(
        tool_grants(&child_of(&rules, &parent)),
        Vec::<&andromeda_policy::GrantSpec>::new()
    );
    // A child copies its parent's grants and never looks at the tools: a
    // parent issued without any (the unbudgeted template, no tools then)
    // gives a child without any, whatever tools its request carries.
    let bare = issue_from_spec(
        &with_tools(&SessionOrigin::Interactive, PostureKind::Disposable, &[]),
        &SessionOrigin::Interactive,
        &p,
    );
    assert_eq!(
        tool_grants(&child_of(&rules_of_default(), &bare)),
        Vec::<&andromeda_policy::GrantSpec>::new()
    );
}

fn rules_of_default() -> RuleSet {
    rules(BUILTIN, TEMPLATES)
}

/// T03 §4.9.3: a re-issue names, for each grant, the replaced envelope's
/// `Generation` grant for the same resource it continues (each at most
/// once; a person's or the operator's grant is carried as signed, never
/// continued), so the issuer keeps its ID.
#[test]
fn a_reissue_continues_the_grants_for_the_same_resources() {
    let p = posture(PostureKind::Disposable);
    let rules = rules(BUILTIN, TEMPLATES);
    let routes = [("local".parse().unwrap(), vec!["small".into()])];
    let origin = SessionOrigin::Interactive;
    let first = envelope_spec(&rules, &request(&origin, &p, &routes)).unwrap();
    assert!(first.grants.iter().all(|g| g.continues.is_none()));
    let mut old = issue_from_spec(&first, &origin, &p);
    // The first grant was a person's: carried by the issuer, not continued.
    old.grants[0].source = andromeda_core::GrantSource::Operator;
    let again = envelope_spec(
        &rules,
        &EnvelopeRequest {
            replaces: Some(&old),
            ..request(&origin, &p, &routes)
        },
    )
    .unwrap();
    assert_eq!(again.grants.len(), old.grants.len());
    assert_eq!(again.grants[0].continues, None);
    for (new, was) in again.grants.iter().zip(&old.grants).skip(1) {
        assert_eq!(new.resource, was.resource);
        assert_eq!(new.continues, Some(was.id));
    }
    // A resource the old envelope did not hold starts a new grant.
    let narrower = envelope_spec(
        &rules,
        &EnvelopeRequest {
            replaces: Some(&old),
            ..request(
                &origin,
                &p,
                &[("local".parse().unwrap(), vec!["other".into()])],
            )
        },
    )
    .unwrap();
    let model = narrower
        .grants
        .iter()
        .find(|g| matches!(g.resource, Resource::Model { .. }))
        .unwrap();
    assert_eq!(model.continues, None);
}

/// #386 review: a re-issue continues each generation tool's grant, so the
/// issuer keeps its ID (`continued` runs after `tools` in `envelope_spec`);
/// a tool the generation no longer has gets no grant, and nothing in the
/// new spec continues its old one.
#[test]
fn a_reissue_keeps_a_tool_grants_id_and_drops_a_removed_tool() {
    let p = posture(PostureKind::Disposable);
    let origin = SessionOrigin::Interactive;
    let rules = rules(BUILTIN, TEMPLATES);
    let all = tools();
    let spec = |tools: &[andromeda_policy::ToolExec], replaces: Option<&Envelope>| {
        envelope_spec(
            &rules,
            &EnvelopeRequest {
                tools,
                replaces,
                ..request(&origin, &p, &[])
            },
        )
        .unwrap()
    };
    let first = spec(&all, None);
    assert_eq!(tool_grants(&first).len(), 2, "{first:?}");
    let old = issue_from_spec(&first, &origin, &p);
    let names = |g: &andromeda_policy::GrantSpec, program: &str| {
        serde_json::to_string(&g.resource)
            .unwrap()
            .contains(program)
    };
    let id_for = |program: &str| {
        let at = first.grants.iter().position(|g| names(g, program)).unwrap();
        old.grants[at].id
    };
    // The same tools again: every tool grant continues its old grant.
    let again = spec(&all, Some(&old));
    for program in [TOOL, NET_TOOL] {
        let grant = tool_grants(&again)
            .into_iter()
            .find(|g| names(g, program))
            .unwrap();
        assert_eq!(grant.continues, Some(id_for(program)), "{program}");
    }
    // The fetcher removed: no grant names it, and its old grant's ID is
    // continued by nothing.
    let fewer: Vec<andromeda_policy::ToolExec> = all
        .iter()
        .filter(|t| t.program.as_path() != std::path::Path::new(NET_TOOL))
        .cloned()
        .collect();
    let without = spec(&fewer, Some(&old));
    assert!(!tool_grants(&without).iter().any(|g| names(g, NET_TOOL)));
    let gone = id_for(NET_TOOL);
    assert!(without.grants.iter().all(|g| g.continues != Some(gone)));
    let kept = tool_grants(&without)
        .into_iter()
        .find(|g| names(g, TOOL))
        .unwrap();
    assert_eq!(kept.continues, Some(id_for(TOOL)));
}

/// T03 §4.9.3 step 2: a re-issue continues a grant whose resource the
/// posture or the model routes narrowed (`scoped` rewrites an exec grant's
/// network and a model grant's selectors), so an automatic tightening does
/// not start a budgeted grant's usage again; a resource made wider starts
/// a new grant, since a confirmation of the old one does not cover it.
#[test]
fn a_reissue_continues_a_grant_the_posture_or_the_routes_narrowed() {
    let text = TEMPLATES
        .replacen(
            "schema = 1",
            r#"
schema = 1
[grant_set.exec_full]
resources = [{type="exec", programs="any", cwd_roots=["${workspace}"], network="full"}]
budget = {uses=5}
"#,
            1,
        )
        .replace(r#""harness_all"]"#, r#""harness_all", "exec_full"]"#);
    let rules = rules(BUILTIN, &text);
    let origin = SessionOrigin::Interactive;
    let (disposable, personal) = (
        posture(PostureKind::Disposable),
        posture(PostureKind::Personal),
    );
    let both = [("local".parse().unwrap(), vec!["big".into(), "small".into()])];
    let one = [("local".parse().unwrap(), vec!["small".into()])];
    let exec = |spec: &andromeda_policy::EnvelopeSpec| {
        spec.grants
            .iter()
            .find(|g| g.budget.as_ref().and_then(|b| b.uses) == Some(5))
            .cloned()
            .unwrap()
    };
    let model = |spec: &andromeda_policy::EnvelopeSpec| {
        spec.grants
            .iter()
            .find(|g| matches!(g.resource, Resource::Model { .. }))
            .cloned()
            .unwrap()
    };
    let id_of = |env: &Envelope, spec: &andromeda_policy::GrantSpec| {
        env.grants
            .iter()
            .find(|g| g.resource == spec.resource)
            .unwrap()
            .id
    };
    let first = envelope_spec(&rules, &request(&origin, &disposable, &both)).unwrap();
    assert!(matches!(
        exec(&first).resource,
        Resource::Exec {
            network: andromeda_core::NetworkNeed::Full,
            ..
        }
    ));
    let old = issue_from_spec(&first, &origin, &disposable);

    // Personal: the exec ceiling is `allowlist`; one model route is gone.
    let narrowed = envelope_spec(
        &rules,
        &EnvelopeRequest {
            replaces: Some(&old),
            ..request(&origin, &personal, &one)
        },
    )
    .unwrap();
    assert!(matches!(
        exec(&narrowed).resource,
        Resource::Exec {
            network: andromeda_core::NetworkNeed::Allowlist,
            ..
        }
    ));
    assert_eq!(exec(&narrowed).continues, Some(id_of(&old, &exec(&first))));
    assert!(
        matches!(&model(&narrowed).resource, Resource::Model { models, .. } if models == &["small"])
    );
    assert_eq!(
        model(&narrowed).continues,
        Some(id_of(&old, &model(&first)))
    );

    // And back: wider again, so new grants.
    let old = issue_from_spec(&narrowed, &origin, &personal);
    let wider = envelope_spec(
        &rules,
        &EnvelopeRequest {
            replaces: Some(&old),
            ..request(&origin, &disposable, &both)
        },
    )
    .unwrap();
    assert_eq!(exec(&wider).continues, None);
    assert_eq!(model(&wider).continues, None);
}

/// T03 §4.9.3 step 5 (Q14 (b), T02 §4.5): a subagent's re-issue keeps
/// what it was lent: its budget and its finite copies' are the replaced
/// envelope's (no more than the template's or the parent grant's now),
/// however much its parent has spent since; a finite copy it did not hold
/// is not made; nothing is lent anew.
#[test]
fn a_subagents_reissue_keeps_what_it_was_lent() {
    let p = posture(PostureKind::Disposable);
    let rules = rules(BUILTIN, TEMPLATES);
    let routes = [("local".parse().unwrap(), vec!["exact".into()])];
    let mut parent = parent_env(&p);
    parent.budget = Budget {
        tokens_out: Some(100),
        ..Budget::default()
    };
    let ten_uses = CapabilityId::new();
    parent.grants[0].id = ten_uses;
    parent.grants[0].budget = Some(Box::new(Budget {
        uses: Some(10),
        ..Budget::default()
    }));
    let spent = Spent {
        template_budget: Budget {
            tokens_out: Some(1000),
            ..Budget::default()
        },
        ..Spent::default()
    };
    let first = child_after(&rules, &parent, &p, &routes, None, &spent).unwrap();
    assert_eq!(first.budget.tokens_out, Some(50));
    let origin = SessionOrigin::Subagent {
        parent: parent.session,
    };
    let old = issue_from_spec(&first, &origin, &p);
    let reissue = |parent: &Envelope, spent: &Spent, old: &Envelope| {
        envelope_spec(
            &rules,
            &EnvelopeRequest {
                origin: &origin,
                requested_mode: None,
                posture: &p,
                parent: Some(ParentFacts {
                    envelope: parent,
                    usage: &spent.usage,
                    grant_usage: &spent.grants,
                    template_budget: &spent.template_budget,
                    generation: andromeda_core::GenerationId::new(1).unwrap(),
                    depth: 0,
                }),
                model_routes: &routes,
                tools: &[],
                replaces: Some(old),
                now: now(),
            },
        )
        .unwrap()
    };
    // The parent spent most of what it had since: a new child would get
    // little; the re-issued one keeps its share and takes nothing more.
    let since = Spent {
        usage: tokens(90),
        grants: BTreeMap::from([(
            ten_uses,
            Usage {
                uses: 9,
                ..Usage::default()
            },
        )]),
        template_budget: spent.template_budget.clone(),
    };
    let again = reissue(&parent, &since, &old);
    assert_eq!(again.budget, first.budget);
    assert_eq!(again.allocation, Usage::default());
    assert_eq!(again.grants.len(), 1);
    assert_eq!(again.grants[0].budget, first.grants[0].budget);
    assert_eq!(again.grants[0].allocated_from, None);
    assert_eq!(again.grants[0].continues, Some(old.grants[0].id));

    // The template is smaller now, and so is the parent grant: the kept
    // share is capped by both.
    let mut smaller = parent.clone();
    smaller.grants[0].budget = Some(Box::new(Budget {
        uses: Some(2),
        ..Budget::default()
    }));
    let capped = Spent {
        template_budget: Budget {
            tokens_out: Some(20),
            ..Budget::default()
        },
        ..Spent::default()
    };
    let again = reissue(&smaller, &capped, &old);
    assert_eq!(again.budget.tokens_out, Some(20));
    assert_eq!(
        again.grants[0].budget.as_ref().and_then(|b| b.uses),
        Some(2)
    );

    // The parent grant is unlimited now: the copy stays as finite as it was.
    let mut unlimited = parent.clone();
    unlimited.grants[0].budget = None;
    let again = reissue(&unlimited, &spent, &old);
    assert_eq!(again.grants[0].budget, first.grants[0].budget);

    // A finite copy the old child held only unlimited is not made.
    let mut old_unlimited = old.clone();
    old_unlimited.grants[0].budget = None;
    let again = reissue(&parent, &spent, &old_unlimited);
    assert_eq!(again.grants, vec![]);
}

fn tokens(tokens_out: u64) -> Usage {
    Usage {
        tokens_out,
        ..Usage::default()
    }
}
