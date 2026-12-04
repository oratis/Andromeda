use andromeda_core::{
    Action, ChangeDirection, EnvPolicy, HarnessKind, ModelPurpose, NetworkNeed, PackageManager,
    PackageOp, Ring,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

fn check_strings<T: Serialize + DeserializeOwned>(values: &[&str]) {
    for &name in values {
        let item = serde_json::from_value::<T>(json!(name)).unwrap();
        assert_eq!(serde_json::to_value(item).unwrap(), json!(name));
        assert!(serde_json::from_value::<T>(json!({name: null})).is_err());
    }
    for value in [json!("unknown"), json!(0), Value::Null, json!([])] {
        assert!(serde_json::from_value::<T>(value).is_err());
    }
}

#[test]
fn scalar_enum_fields_require_a_json_string() {
    check_strings::<PackageManager>(&["apt", "pkg", "npm", "pip", "cargo", "other"]);
    check_strings::<PackageOp>(&["install", "remove", "upgrade"]);
    check_strings::<ModelPurpose>(&[
        "chat",
        "plan",
        "execute",
        "triage",
        "summarize",
        "embed",
        "other",
    ]);
    check_strings::<NetworkNeed>(&["none", "gateway_only", "allowlist", "full"]);
    check_strings::<Ring>(&["ring0", "ring1", "ring2"]);
    check_strings::<ChangeDirection>(&["tighten", "loosen", "neutral"]);
    check_strings::<HarnessKind>(&[
        "tool",
        "skill",
        "agent",
        "hook",
        "memory",
        "schedule",
        "channel",
        "ui_panel",
        "service",
        "package",
        "model_provider",
        "model_route",
        "policy_rule",
        "harness_param",
        "lisa_config",
    ]);

    let payload = json!({"kind":"package_change","manager":{"apt":null},"operation":"install","packages":["curl"]});
    assert!(serde_json::from_value::<Action>(payload).is_err());
}

#[test]
fn standalone_environment_uses_the_same_validation_as_an_action() {
    for key in [
        "PATH",
        "HOME",
        "LD_LIBRARY_PATH",
        "LISA_ID",
        "andromeda_session",
        "Https_Proxy",
    ] {
        assert!(
            serde_json::from_value::<EnvPolicy>(json!({"mode":"explicit","vars":{key:"fixture"}}))
                .is_err()
        );
    }
    for key in ["LANG", "PROJECT", "path", "lisa_id", "ld_value"] {
        assert!(
            serde_json::from_value::<EnvPolicy>(json!({"mode":"explicit","vars":{key:"fixture"}}))
                .is_ok()
        );
    }
}
