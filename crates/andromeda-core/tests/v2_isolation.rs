use andromeda_core::{
    DegradedReason, EgressControl, IsolationAttestation, IsolationLevel, MachineBoundary, Posture,
    PostureKind, PrincipalSeparation, SandboxFeature, isolation_satisfied,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn posture_wire() -> Value {
    json!({
        "kind":"personal", "boundary":"vm", "principal_separation":"degraded",
        "egress_control":"cooperative", "sandbox_backend":"linux-landlock",
        "sandbox_features":[{"feature":"uid_separation"},{"feature":"landlock","abi":6},
                            {"feature":"personal_data_hidden"}],
        "personal_mounts":["/mnt/host home","/mnt/机主"], "cpu_limit_millis":2000,
        "memory_limit_bytes":6_442_450_944_u64,
        "degraded":[{"code":"egress_not_enforced","message":"No enforced egress filter"}],
        "determined_at":"2026-12-03T15:00:02Z"
    })
}

fn check_golden<T: Serialize + DeserializeOwned>(golden: &Value) {
    let parsed: T = serde_json::from_value(golden.clone()).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), *golden);
}

#[test]
fn wire_contracts_are_pinned() {
    check_golden::<Posture>(&posture_wire());
    check_golden::<IsolationAttestation>(&json!({
        "level":"micro_vm","features":[{"feature":"cgroup_limits"},{"feature":"landlock","abi":6}],
        "boundary":"app_sandbox","backend":"probe-fixture"
    }));
    for name in ["container", "vm", "jail", "app_sandbox", "none", "unknown"] {
        check_golden::<MachineBoundary>(&json!(name));
    }
    for name in ["disposable", "personal"] {
        check_golden::<PostureKind>(&json!(name));
    }
    for name in ["enforced", "cooperative", "none"] {
        check_golden::<EgressControl>(&json!(name));
    }
    for name in ["full", "degraded"] {
        check_golden::<PrincipalSeparation>(&json!(name));
    }
    for name in [
        "uid_separation",
        "no_new_privs",
        "rlimits",
        "cgroup_limits",
        "seccomp",
        "user_namespace",
        "mount_namespace",
        "network_namespace",
        "jail",
        "capsicum",
        "rctl",
        "personal_data_hidden",
    ] {
        check_golden::<SandboxFeature>(&json!({"feature":name}));
        assert!(serde_json::from_value::<SandboxFeature>(json!({"feature":name,"abi":1})).is_err());
    }
    check_golden::<SandboxFeature>(&json!({"feature":"landlock","abi":255}));
    check_golden::<DegradedReason>(&json!({"code":"future_code","message":"explanation"}));
}

#[test]
fn invalid_proofs_and_malformed_postures_are_rejected() {
    for bad in [
        json!("seccomp"),
        json!({}),
        json!({"feature":"other"}),
        json!({"feature":"landlock"}),
        json!({"feature":"landlock","abi":256}),
        json!({"feature":"landlock","abi":1,"unknown":0}),
    ] {
        assert!(serde_json::from_value::<SandboxFeature>(bad).is_err());
    }
    let mut doc =
        json!({"level":"sandbox","features":[],"boundary":"container","backend":"fixture"});
    for (name, value) in [
        ("level", json!({"sandbox":null})),
        ("boundary", json!({"container":null})),
        ("features", json!(["seccomp"])),
        ("extra", json!(1)),
    ] {
        let mut bad = doc.clone();
        bad[name] = value;
        assert!(serde_json::from_value::<IsolationAttestation>(bad).is_err());
    }
    doc.as_object_mut().unwrap().remove("level");
    assert!(serde_json::from_value::<IsolationAttestation>(doc).is_err());
    let tuple = json!(["sandbox", [], "container", "fixture"]);
    assert!(serde_json::from_value::<IsolationAttestation>(tuple).is_err());
    let mut bad = posture_wire();
    bad["degraded"][0]["other"] = json!(true);
    assert!(serde_json::from_value::<Posture>(bad).is_err());
    for (name, value) in [
        ("extra", json!(1)),
        ("kind", json!("default")),
        ("principal_separation", json!("unknown")),
        ("determined_at", json!(4)),
        ("determined_at", json!("2026-12-03T16:00:02+01:00")),
        ("sandbox_features", json!({})),
        ("memory_limit_bytes", json!(-1)),
    ] {
        let mut bad = posture_wire();
        bad[name] = value;
        assert!(serde_json::from_value::<Posture>(bad).is_err());
    }
}

#[test]
fn all_384_policy_combinations_are_pinned() {
    let mut posture: Posture = serde_json::from_value(posture_wire()).unwrap();
    let levels = [
        IsolationLevel::None,
        IsolationLevel::Sandbox,
        IsolationLevel::MicroVm,
        IsolationLevel::Brokered,
    ];
    // Rows are required levels and columns are supplied levels, in the order above.
    let standard = [
        [true, true, true, true],
        [false, true, true, false],
        [false, false, true, false],
        [false, false, false, true],
    ];
    for (row, required) in levels.into_iter().enumerate() {
        for (column, provided) in levels.into_iter().enumerate() {
            for (boundary, outer) in [
                (MachineBoundary::Container, true),
                (MachineBoundary::Vm, true),
                (MachineBoundary::Jail, true),
                (MachineBoundary::AppSandbox, false),
                (MachineBoundary::None, false),
                (MachineBoundary::Unknown, false),
            ] {
                for kind in [PostureKind::Disposable, PostureKind::Personal] {
                    posture.kind = kind;
                    for hidden in [false, true] {
                        // The posture can advertise different features and an outer boundary.
                        // Only the invocation attestation supplies evidence for these two checks.
                        posture.boundary = if outer {
                            MachineBoundary::None
                        } else {
                            MachineBoundary::Vm
                        };
                        posture.sandbox_features = if hidden {
                            BTreeSet::new()
                        } else {
                            BTreeSet::from([SandboxFeature::PersonalDataHidden])
                        };
                        let proof = IsolationAttestation {
                            level: provided,
                            boundary,
                            backend: "fixture".into(),
                            features: if hidden {
                                BTreeSet::from([SandboxFeature::PersonalDataHidden])
                            } else {
                                BTreeSet::new()
                            },
                        };
                        let replace = row == 2
                            && column == 1
                            && outer
                            && (kind == PostureKind::Disposable || hidden);
                        assert_eq!(
                            isolation_satisfied(required, &proof, &posture),
                            standard[row][column] || replace,
                            "{required:?}, {provided:?}, {boundary:?}, {kind:?}, hidden={hidden}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn digest_covers_canonical_json_except_observation_time() {
    let golden = posture_wire();
    let digest = |doc| {
        serde_json::from_value::<Posture>(doc)
            .unwrap()
            .digest()
            .unwrap()
    };
    let expected = "b091231fbaa41efeb3811756efa2fc552c6440649ab4727ca6a4a5c730164ea4";
    assert_eq!(digest(golden.clone()), expected);
    let mut reordered = golden.clone();
    reordered["sandbox_features"]
        .as_array_mut()
        .unwrap()
        .reverse();
    reordered["determined_at"] = json!("2027-01-01T00:00:00Z");
    assert_eq!(digest(reordered), expected);
    for (field, replacement) in [
        ("kind", json!("disposable")),
        ("boundary", json!("jail")),
        ("principal_separation", json!("full")),
        ("egress_control", json!("none")),
        ("sandbox_backend", json!("none")),
        ("sandbox_features", json!([])),
        ("personal_mounts", json!([])),
        ("degraded", json!([])),
        ("cpu_limit_millis", Value::Null),
        ("memory_limit_bytes", Value::Null),
    ] {
        let mut changed = golden.clone();
        changed[field] = replacement;
        assert_ne!(digest(changed), expected, "digest omitted {field}");
    }
}

#[cfg(unix)]
#[test]
fn a_non_utf8_mount_returns_a_digest_error() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let mut posture: Posture = serde_json::from_value(posture_wire()).unwrap();
    posture
        .personal_mounts
        .push(OsString::from_vec(b"/mnt/private-\xff".to_vec()).into());
    assert!(posture.digest().is_err());
}
