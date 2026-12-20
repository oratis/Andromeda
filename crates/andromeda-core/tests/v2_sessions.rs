use andromeda_core::{
    Action, Budget, CallRequest, Decision, Effect, Envelope, ExecConstraints, ExecLimits,
    InvalidCall, RiskLevel, SessionOrigin,
};
use serde_json::{Value, json};

const ID: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";

fn envelope(origin: Value) -> Value {
    let mut wire = json!({"id":ID,"session":ID,"issued_to":"harness","generation":1,"mode":"ask_mutating",
        "grants":[{"id":ID,"resource":{"type":"files","root":"/workspace","access":"read"},"issued_to":"harness",
        "session":ID,"issued_at":"2026-12-03T10:00:00Z","expires_at":null,"confirmation":"never","budget":null,
        "source":{"from":"generation","generation":1},"signature":{"key_id":"kernel","sig":"ab".repeat(64)}}],
        "budget":Budget::default(),"posture_digest":"a".repeat(64),"issued_at":"2026-12-03T10:00:00Z",
        "expires_at":"2026-12-03T11:00:00Z","signature":{"key_id":"kernel","sig":"cd".repeat(64)}});
    wire["origin"] = origin;
    wire
}

fn request(actions: Vec<Value>) -> Value {
    let mut wire =
        json!({"call":ID,"tool":"terminal","summary":"例行检查","input_digest":"f".repeat(64)});
    wire["actions"] = Value::Array(actions);
    wire
}

fn reason() -> Value {
    json!({"kind":"reason"})
}

fn constraints() -> Value {
    json!({"profile":"workspace","limits":{"wall_seconds":5,"cpu_seconds":1,"memory_bytes":null,"max_processes":null,"output_bytes":1024},"network":"none","write_roots":["/workspace"]})
}

fn execute() -> Value {
    let c = constraints();
    json!({"kind":"execute","program":"true","args":[],"cwd":"/workspace","env":{"mode":"minimal"},
        "network":c["network"],"write_roots":c["write_roots"],"limits":c["limits"]})
}

fn ring0() -> Value {
    json!({"kind":"harness_change","change":ID,"content_digest":"0".repeat(64),"classification":{
        "ring":"ring0","direction":"neutral","kinds":[],"executable":false,"adds_egress":[],"adds_secret_refs":[],"packages":[]}})
}

fn decision(effect: &str, risk: Value, reasons: &[&str]) -> Value {
    let reasons: Vec<_> = reasons
        .iter()
        .map(|code| json!({"code":code,"message":"fixture"}))
        .collect();
    let mut wire = json!({"call":ID,"effect":effect,"reasons":reasons,"approval":if effect=="ask" {Some(ID)} else {None},"constraints":null,"audit_seq":1});
    wire["risk"] = risk;
    wire
}

#[test]
fn envelopes_roundtrip_all_origins_and_bound_grants() {
    for origin in [
        json!({"origin":"interactive"}),
        json!({"origin":"heartbeat"}),
        json!({"origin":"channel","name":"inbox"}),
        json!({"origin":"subagent","parent":ID}),
        json!({"origin":"task","task":ID,"external_ref":null}),
        json!({"origin":"task","task":null,"external_ref":"工".repeat(128)}),
        json!({"origin":"task","task":ID,"external_ref":"external"}),
    ] {
        let wire = envelope(origin);
        let env: Envelope = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(env).unwrap(), wire);
    }
    let mut wire = envelope(json!({"origin":"interactive"}));
    let grant = wire["grants"][0].clone();
    wire["grants"] = json!(vec![grant.clone(); 256]);
    assert!(serde_json::from_value::<Envelope>(wire.clone()).is_ok());
    wire["grants"].as_array_mut().unwrap().push(grant);
    assert!(serde_json::from_value::<Envelope>(wire).is_err());
}

#[test]
fn envelope_binding_and_nested_wire_are_checked() {
    for bad in [
        json!({"origin":"interactive","task":ID}),
        json!({"origin":"heartbeat","name":"x"}),
        json!({"origin":"unknown"}),
        json!({"origin":"channel","name":"BAD"}),
        json!({"origin":"task"}),
        json!({"origin":"task","external_ref":""}),
        json!({"origin":"task","external_ref":"工".repeat(129)}),
        json!({"origin":"task","task":ID.to_uppercase()}),
        json!({"origin":"task","task":ID,"other":true}),
        json!({"origin":"subagent","parent":ID,"task":ID}),
    ] {
        assert!(
            serde_json::from_value::<SessionOrigin>(bad.clone()).is_err(),
            "{bad}"
        );
    }
    for (key, value) in [
        ("issued_to", json!("operator")),
        ("expires_at", json!("2026-12-03T09:59:59Z")),
        ("expires_at", json!("2026-12-03T10:00:00Z")),
        ("posture_digest", json!("F".repeat(64))),
        ("mode", json!({"auto":null})),
        ("signature", Value::Null),
        ("budget", json!({"unknown":1})),
        ("grants", json!([{"unknown":true}])),
        ("extra", json!(true)),
    ] {
        let mut wire = envelope(json!({"origin":"heartbeat"}));
        wire[key] = value;
        assert!(serde_json::from_value::<Envelope>(wire).is_err(), "{key}");
    }
}

#[test]
fn call_wire_rejects_malformed_fields_and_keeps_semantic_denials() {
    let mut valid = request(vec![reason(); 16]);
    valid["summary"] = json!("工".repeat(200));
    let call: CallRequest = serde_json::from_value(valid.clone()).unwrap();
    assert_eq!(serde_json::to_value(&call).unwrap(), valid);
    assert!(call.validate_actions().is_ok());
    for (key, bad) in [
        ("summary", json!("工".repeat(201))),
        ("summary", json!("a\nb")),
        ("input_digest", json!("F".repeat(64))),
        ("input_digest", json!("1".repeat(63))),
        ("tool", json!("invalid tool")),
        ("other", json!("bad")),
        ("actions", json!({"kind":"reason"})),
    ] {
        let mut wire = valid.clone();
        wire[key] = bad;
        assert!(
            serde_json::from_value::<CallRequest>(wire).is_err(),
            "{key}"
        );
    }
    for actions in [vec![], vec![reason(); 17], vec![execute(), execute()]] {
        let call: CallRequest = serde_json::from_value(request(actions)).unwrap();
        assert_eq!(
            call.validate_actions(),
            Err(InvalidCall::UnsupportedCallShape)
        );
        assert_eq!(call.minimum_risk(), None);
        let d: Decision =
            serde_json::from_value(decision("deny", Value::Null, &["unsupported_call_shape"]))
                .unwrap();
        d.validate_for(&call).unwrap();
    }
    let mut bad_env = execute();
    bad_env["env"] = json!({"mode":"explicit","vars":{"HOME":"fixture"}});
    for action in [json!({"kind":"read_file","path":"relative"}), bad_env] {
        assert!(serde_json::from_value::<Action>(action.clone()).is_err());
        let call: CallRequest = serde_json::from_value(request(vec![action])).unwrap();
        assert!(matches!(
            call.validate_actions(),
            Err(InvalidCall::InvalidAction(_))
        ));
        assert!(call.minimum_risk().is_none());
    }
    let mut bad_env = execute();
    bad_env["env"] = json!({"mode":"minimal","extra":true});
    for malformed in [
        bad_env,
        json!({"kind":"unknown"}),
        json!({"kind":"reason","extra":true}),
        json!({"kind":"read_file","path":12}),
    ] {
        assert!(serde_json::from_value::<CallRequest>(request(vec![malformed])).is_err());
    }
}

#[test]
fn decisions_bind_actions_approvals_and_constraints() {
    let plain: CallRequest = serde_json::from_value(request(vec![reason()])).unwrap();
    let exec: CallRequest = serde_json::from_value(request(vec![reason(), execute()])).unwrap();
    assert_eq!(exec.minimum_risk(), Some(RiskLevel::L2StrongIsolation));
    let mut allowed = decision("allow", json!("l2_strong_isolation"), &[]);
    allowed["constraints"] = constraints();
    let ask = decision("ask", json!("l2_strong_isolation"), &["needs_confirmation"]);
    let denied = decision("deny", json!("l2_strong_isolation"), &["deny_rule"]);
    for wire in [allowed.clone(), ask, denied] {
        let d: Decision = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(&d).unwrap(), wire);
        d.validate_for(&exec).unwrap();
        assert!(d.validate_for(&plain).is_err());
    }
    allowed["constraints"] = Value::Null;
    let d: Decision = serde_json::from_value(allowed).unwrap();
    assert!(d.validate_for(&exec).is_err());
    let mut d: Decision =
        serde_json::from_value(decision("allow", json!("l0_reasoning"), &[])).unwrap();
    let unrated: Decision =
        serde_json::from_value(decision("deny", Value::Null, &["deny_rule"])).unwrap();
    assert!(unrated.validate_for(&plain).is_err());
    d.validate_for(&plain).unwrap();
    d.constraints = Some(serde_json::from_value(constraints()).unwrap());
    assert!(d.validate_for(&plain).is_err());
    d.constraints = None;
    d.call = andromeda_core::CallId::new();
    assert!(d.validate_for(&plain).is_err());
}

#[test]
fn unrated_denials_write_explicit_null_for_ring0_in_any_position() {
    for actions in [
        vec![ring0()],
        vec![execute(), ring0()],
        vec![ring0(), execute()],
    ] {
        let req: CallRequest = serde_json::from_value(request(actions)).unwrap();
        assert_eq!(req.minimum_risk(), None);
        let wire = decision("deny", Value::Null, &["ring0_immutable"]);
        let mut d: Decision = serde_json::from_value(wire.clone()).unwrap();
        d.validate_for(&req).unwrap();
        assert_eq!(serde_json::to_value(&d).unwrap(), wire);
        d.risk = Some(RiskLevel::L3ExternalSideEffect);
        assert!(d.validate_for(&req).is_err());
        d.reasons[0].code = "deny_rule".to_owned();
        assert!(d.validate_for(&req).is_err());
    }
    let req: CallRequest = serde_json::from_value(request(vec![reason()])).unwrap();
    for code in [
        "stopped",
        "principal_mismatch",
        "envelope_stale",
        "session_closed",
    ] {
        let wire = decision("deny", Value::Null, &[code]);
        let d: Decision = serde_json::from_value(wire.clone()).unwrap();
        d.validate_for(&req).unwrap();
        assert_eq!(serde_json::to_value(d).unwrap(), wire);
        assert!(
            serde_json::from_value::<Decision>(decision("deny", json!("l0_reasoning"), &[code]))
                .is_err()
        );
    }
}

#[test]
fn decision_wire_rejects_missing_risk_and_inconsistent_state() {
    let mut missing = decision("deny", Value::Null, &["stopped"]);
    missing.as_object_mut().unwrap().remove("risk");
    let mut bad_approval = decision("ask", json!("l1_sandboxed"), &["needs_confirmation"]);
    bad_approval["approval"] = Value::Null;
    let mut denied_with_constraints =
        decision("deny", json!("l2_strong_isolation"), &["deny_rule"]);
    denied_with_constraints["constraints"] = constraints();
    for wire in [
        missing,
        bad_approval,
        denied_with_constraints,
        decision("deny", Value::Null, &[]),
        decision("ask", Value::Null, &["needs_confirmation"]),
        decision("allow", Value::Null, &[]),
    ] {
        assert!(
            serde_json::from_value::<Decision>(wire.clone()).is_err(),
            "{wire}"
        );
    }
    for (key, bad) in [
        ("risk", json!({"l0_reasoning":null})),
        ("effect", json!({"allow":null})),
        ("audit_seq", json!(0)),
        ("approval", json!(ID)),
        ("other", json!(false)),
        (
            "reasons",
            json!([{"code":"code","message":"message","other":true}]),
        ),
    ] {
        let mut wire = decision("allow", json!("l0_reasoning"), &[]);
        wire[key] = bad;
        assert!(serde_json::from_value::<Decision>(wire).is_err(), "{key}");
    }
    let mut wire = constraints();
    wire["write_roots"] = json!(["relative"]);
    assert!(serde_json::from_value::<andromeda_core::ExecConstraints>(wire).is_err());
    assert_eq!(serde_json::to_value(Effect::Deny).unwrap(), json!("deny"));
}

#[test]
fn request_and_decision_require_named_json_objects() {
    assert!(
        serde_json::from_value::<CallRequest>(
            json!([ID,"terminal",[{"kind":"reason"}],"ok","f".repeat(64)])
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<Decision>(
            json!([ID,"deny",null,[{"code":"stopped","message":"stop"}],null,null,1])
        )
        .is_err()
    );
    let mut d = decision("deny", Value::Null, &["stopped"]);
    d["reasons"] = json!([["stopped", "stop"]]);
    assert!(serde_json::from_value::<Decision>(d).is_err());
    let mut e = execute();
    e["limits"] = json!([5, 1, null, null, 1024]);
    assert!(serde_json::from_value::<CallRequest>(request(vec![e])).is_err());
    let mut env = envelope(json!({"origin":"interactive"}));
    env["signature"] = json!(["kernel", "0".repeat(128)]);
    assert!(serde_json::from_value::<Envelope>(env).is_err());
}

/// The third nested field read through `encoding::object` (#356 review):
/// `ExecConstraints.limits` refuses the array form of `ExecLimits`, which
/// `ExecLimits` on its own takes, so the refusal is the field's.
#[test]
fn exec_constraints_limits_refuse_the_array_form() {
    assert!(serde_json::from_value::<ExecConstraints>(constraints()).is_ok());
    let mut c = constraints();
    c["limits"] = json!([5, 1, null, null, 1024]);
    assert!(serde_json::from_value::<ExecLimits>(c["limits"].clone()).is_ok());
    assert!(serde_json::from_value::<ExecConstraints>(c).is_err());
}
