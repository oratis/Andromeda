use std::{fmt::Debug, str::FromStr};

use andromeda_core::{
    ActionId, ApprovalId, CallId, ChangeId, EnvelopeId, GenerationId, ItemName, Principal,
    PrincipalInfo, ProviderId, SecretName, SessionId,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

const UUID: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";

fn assert_wire<T>(wire: &str)
where
    T: FromStr + DeserializeOwned + Serialize + PartialEq + Debug,
    T::Err: Debug,
{
    let id = T::from_str(wire).unwrap();
    assert_eq!(serde_json::to_value(&id).unwrap(), json!(wire));
    assert_eq!(serde_json::from_value::<T>(json!(wire)).unwrap(), id);
}

fn rejects<T: FromStr + DeserializeOwned>(value: &str) {
    assert!(
        T::from_str(value).is_err(),
        "{value:?} parsed as {}",
        std::any::type_name::<T>()
    );
    assert!(serde_json::from_value::<T>(json!(value)).is_err());
}

fn check_uuid<T>()
where
    T: FromStr + DeserializeOwned + Serialize + PartialEq + Debug + Default + ToString,
    T::Err: Debug,
{
    assert_wire::<T>(UUID);
    assert_wire::<T>(&T::default().to_string());
    for invalid in [
        UUID.to_uppercase(),
        UUID.replace('-', ""),
        UUID.replace("-4c37", "-1c37"),
        UUID.replace("-81e0", "-01e0"),
        format!("urn:uuid:{UUID}"),
        format!("{{{UUID}}}"),
        "00000000-0000-0000-0000-000000000000".into(),
    ] {
        rejects::<T>(&invalid);
    }
    assert!(serde_json::from_value::<T>(Value::Null).is_err());
}

#[test]
fn v2_ids_require_canonical_v4_uuid_strings() {
    check_uuid::<SessionId>();
    check_uuid::<CallId>();
    check_uuid::<EnvelopeId>();
    check_uuid::<ChangeId>();
    check_uuid::<ApprovalId>();

    // Legacy records continue to use the historical UUID parser.
    let old: andromeda_core::v1::ActionId = UUID.to_uppercase().parse::<ActionId>().unwrap();
    assert_eq!(old.to_string(), UUID);
}

#[test]
fn names_enforce_ascii_alphabets_and_wire_lengths() {
    assert_wire::<SecretName>("anthropic_api_key");
    assert_wire::<ItemName>("repo_digest");
    assert_wire::<ProviderId>("open-ai2");
    assert_wire::<SecretName>(&"a".repeat(64));
    assert_wire::<ItemName>(&"a".repeat(64));
    assert_wire::<ProviderId>(&"a".repeat(32));
    rejects::<SecretName>(&"a".repeat(65));
    rejects::<ItemName>(&"a".repeat(65));
    rejects::<ProviderId>(&"a".repeat(33));
    rejects::<ProviderId>("a_b");
    rejects::<SecretName>("a-b");
    rejects::<ItemName>("a-b");
    for value in [
        "", "1abc", "abC", "å", "a/b", "a.b", "a b", "abc\0", "_a", "-a",
    ] {
        rejects::<SecretName>(value);
        rejects::<ItemName>(value);
        rejects::<ProviderId>(value);
    }
    assert!(SecretName::new("a/b").is_err());
    assert_eq!(ItemName::new("a").unwrap().as_str(), "a");
}

#[test]
fn generation_wire_is_a_positive_integer() {
    for n in [1, 17, u64::MAX] {
        let generation = GenerationId::new(n).unwrap();
        assert_eq!(generation.get(), n);
        assert_eq!(generation.to_string().parse(), Ok(generation));
        assert_eq!(serde_json::to_value(generation).unwrap(), json!(n));
        assert_eq!(
            serde_json::from_value::<GenerationId>(json!(n)).unwrap(),
            generation
        );
    }
    for value in ["0", "-1", "1.5", "18446744073709551616", "+1", "01", ""] {
        assert!(value.parse::<GenerationId>().is_err());
    }
    for value in [json!(0), json!(-1), json!(1.5), json!("1"), Value::Null] {
        assert!(serde_json::from_value::<GenerationId>(value).is_err());
    }
}

#[test]
fn only_authenticated_principal_names_round_trip() {
    for role in ["operator", "host", "harness", "tool", "kernel", "viewer"] {
        assert_wire::<Principal>(role);
    }
    for role in ["unknown", "", "root", "Tool"] {
        rejects::<Principal>(role);
    }
    assert!(serde_json::from_value::<Principal>(json!({"operator": null})).is_err());
    let info = PrincipalInfo {
        principal: Principal::Tool,
        uid: Some(1001),
    };
    assert_eq!(
        serde_json::to_value(info).unwrap(),
        json!({"principal":"tool","uid":1001})
    );
    for invalid in [
        json!({"principal":"unknown"}),
        json!({"uid":1001}),
        json!({"principal":"tool","uid":-1}),
        json!({"principal":"tool","grant":true}),
    ] {
        assert!(serde_json::from_value::<PrincipalInfo>(invalid).is_err());
    }
}
