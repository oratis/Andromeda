use andromeda_core::{
    Budget, ConfirmationPolicy, Envelope, Grant, PackageOp, PermissionMode, Posture, PostureKind,
    ProviderId, Resource, SessionOrigin, Usage,
};
use andromeda_policy::{
    EnvelopeRequest, ParentFacts, PathVars, RuleSet, RuleSource, TemplateError, envelope_spec,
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
fn child_follows_the_verified_parent_scope_and_does_not_reissue_finite_allowances() {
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
    assert_eq!(issue(&env, 4), Err(TemplateError::TooDeep));
    env.budget.tokens_out = Some(100);
    assert_eq!(
        issue(&env, 0),
        Err(TemplateError::DelegationAccountingRequired)
    );
    env.budget = Budget::default();
    env.grants[0].budget = Some(Budget {
        uses: Some(1),
        ..Budget::default()
    });
    assert_eq!(
        issue(&env, 0),
        Err(TemplateError::DelegationAccountingRequired)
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
