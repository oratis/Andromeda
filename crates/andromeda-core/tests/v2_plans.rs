use andromeda_core::{
    Action, ActionKind, ActionPlanV2, ActionSpec, ActionSpecV2, PlanUpgradeError,
    PlanValidationError, VersionedActionPlan, v1,
};
use serde_json::{Value, json};

fn old_step(kind: &ActionKind, target: &str, arguments: &Value) -> ActionSpec {
    serde_json::from_value(json!({
        "id":"00000000-0000-4000-8000-000000000002", "name":"step",
        "kind":kind, "target":target, "arguments":arguments,
        "risk":"l3_external_side_effect","recovery":"compensate"
    }))
    .unwrap()
}

fn plan(version: u32, actions: &Value) -> Value {
    json!({
        "actions":actions,"intent":{"created_at":"2026-12-01T00:00:00Z","requested_by":"fixture","summary":"inspection"},
        "task_id":"00000000-0000-4000-8000-000000000001","schema_version":version
    })
}

fn step() -> Value {
    json!({"id":"00000000-0000-4000-8000-000000000002","name":"inspect",
           "action":{"kind":"inspect","path":"/mnt/data"},"depends_on":[],
           "risk":"l1_sandboxed","recovery":"none"})
}

#[test]
fn all_legacy_kinds_have_explicit_conversions() {
    for (kind, target, args, typed) in [
        (ActionKind::Reason, "", json!({}), json!({"kind":"reason"})),
        (
            ActionKind::Inspect,
            "/a",
            json!({}),
            json!({"kind":"inspect","path":"/a"}),
        ),
        (
            ActionKind::ReadFile,
            "/a",
            json!({}),
            json!({"kind":"read_file","path":"/a"}),
        ),
        (
            ActionKind::WriteFile,
            "/a",
            json!({}),
            json!({"kind":"write_file","path":"/a"}),
        ),
        (
            ActionKind::CreateDirectory,
            "/a",
            json!({}),
            json!({"kind":"create_directory","path":"/a"}),
        ),
        (
            ActionKind::DeleteFile,
            "/a",
            json!({}),
            json!({"kind":"delete_file","path":"/a"}),
        ),
        (
            ActionKind::MoveFile,
            "/a",
            json!({"destination":"/b"}),
            json!({"kind":"move_file","source":"/a","destination":"/b"}),
        ),
        (
            ActionKind::ParseUntrustedContent,
            "/a",
            json!({}),
            json!({"kind":"parse_untrusted_content","path":"/a"}),
        ),
        (
            ActionKind::NetworkRequest,
            "example.test",
            json!({}),
            json!({"kind":"network_request","host":"example.test","port":null}),
        ),
        (
            ActionKind::NetworkRequest,
            "127.0.0.1:443",
            json!({}),
            json!({"kind":"network_request","host":"127.0.0.1","port":443}),
        ),
        (
            ActionKind::NetworkRequest,
            "[::1]:443",
            json!({}),
            json!({"kind":"network_request","host":"::1","port":443}),
        ),
        (
            ActionKind::SystemChange,
            "timezone",
            json!({}),
            json!({"kind":"system_change","key":"timezone"}),
        ),
        (
            ActionKind::ExternalCall,
            "calendar:events:list",
            json!({}),
            json!({"kind":"external_call","service":"calendar","operation":"events:list"}),
        ),
    ] {
        let action = Action::try_from(&old_step(&kind, target, &args)).unwrap();
        assert_eq!(serde_json::to_value(action).unwrap(), typed);
    }
}

#[test]
fn ambiguous_or_unrepresentable_inputs_do_not_upgrade() {
    for (kind, target, args) in [
        (ActionKind::Reason, "surprise", json!({})),
        (ActionKind::ReadFile, "/a", json!({"limit":"5"})),
        (ActionKind::ReadFile, "relative", json!({})),
        (ActionKind::MoveFile, "/a", json!({})),
        (
            ActionKind::MoveFile,
            "/a",
            json!({"destination":"/b","source":"/c"}),
        ),
        (ActionKind::ExternalCall, "calendar", json!({})),
        (ActionKind::ExternalCall, ":op", json!({})),
        (ActionKind::ExternalCall, "calendar:", json!({})),
        (ActionKind::SystemChange, "", json!({})),
    ] {
        assert!(Action::try_from(&old_step(&kind, target, &args)).is_err());
    }
    for target in [
        "example.test:abc",
        "example.test:65536",
        "example.test:",
        "example.test:+80",
        "http://example.test",
        "::1",
        "2001:db8::2:443",
        "[invalid]:443",
        "[::1]extra",
    ] {
        assert!(
            Action::try_from(&old_step(&ActionKind::NetworkRequest, target, &json!({}))).is_err(),
            "{target}"
        );
    }
}

#[test]
fn v2_json_uses_the_embedded_version_and_rejects_legacy_fields() {
    for version in [1, 2] {
        let doc = plan(version, &json!([]));
        let parsed: VersionedActionPlan = serde_json::from_value(doc.clone()).unwrap();
        assert!(matches!(
            (version, &parsed),
            (1, VersionedActionPlan::V1(_)) | (2, VersionedActionPlan::V2(_))
        ));
        assert_eq!(serde_json::to_value(parsed).unwrap(), doc);
    }
    let doc = plan(2, &json!([step()]));
    let parsed: VersionedActionPlan =
        serde_json::from_slice(&serde_json::to_vec(&doc).unwrap()).unwrap();
    let VersionedActionPlan::V2(v2) = parsed else {
        panic!("expected v2")
    };
    assert_eq!(serde_json::to_value(v2).unwrap(), doc);
    for invalid in [
        plan(0, &json!([])),
        plan(3, &json!([])),
        plan(
            2,
            &json!([old_step(&ActionKind::Inspect, "/a", &json!({}))]),
        ),
        plan(1, &json!([step()])),
    ] {
        assert!(serde_json::from_value::<VersionedActionPlan>(invalid).is_err());
    }
    let duplicate = serde_json::to_string(&doc).unwrap().replace(
        r#""kind":"inspect""#,
        r#""kind":"inspect","kind":"read_file""#,
    );
    assert!(serde_json::from_str::<VersionedActionPlan>(&duplicate).is_err());
    let mut invalid = step();
    invalid["required_capabilities"] = json!([]);
    assert!(serde_json::from_value::<ActionSpecV2>(invalid).is_err());
    let mut invalid = step();
    invalid["risk"] = json!({"l1_sandboxed":null});
    assert!(serde_json::from_value::<ActionSpecV2>(invalid).is_err());
    assert!(serde_json::from_value::<ActionPlanV2>(plan(1, &json!([]))).is_err());
}

#[test]
fn v2_validates_graph_and_risk_on_input_and_upgrade() {
    let mut action = step();
    let id = action["id"].clone();
    assert!(serde_json::from_value::<ActionPlanV2>(plan(2, &json!([action, action]))).is_err());
    action["depends_on"] = json!([id]);
    assert!(serde_json::from_value::<ActionPlanV2>(plan(2, &json!([action]))).is_err());
    action["depends_on"] = json!(["00000000-0000-4000-8000-000000000003"]);
    assert!(serde_json::from_value::<ActionPlanV2>(plan(2, &json!([action]))).is_err());
    action["risk"] = json!("l0_reasoning");
    assert!(serde_json::from_value::<ActionSpecV2>(action).is_err());

    let step = old_step(&ActionKind::Inspect, "/a", &json!({}));
    let mut legacy: v1::ActionPlan = serde_json::from_value(plan(1, &json!([step, step]))).unwrap();
    assert!(matches!(
        ActionPlanV2::try_from(&legacy),
        Err(PlanUpgradeError::Dependencies(
            PlanValidationError::DuplicateActionId(_)
        ))
    ));
    legacy.actions.pop();
    legacy.actions[0].risk = andromeda_core::RiskLevel::L0Reasoning;
    assert!(matches!(
        ActionPlanV2::try_from(&legacy),
        Err(PlanUpgradeError::Risk(_))
    ));
    legacy.schema_version = 7;
    assert!(matches!(
        ActionPlanV2::try_from(&legacy),
        Err(PlanUpgradeError::Schema(7))
    ));
}
