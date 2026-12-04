use andromeda_core::{Action, EnvPolicy, InvalidAction, RiskLevel, action::MAX_ARGV_BYTES};
use serde_json::{Value, json};

fn execute() -> Value {
    json!({
        "kind": "execute", "program": "cargo", "args": ["test"], "cwd": "/workspace",
        "env": {"mode": "minimal"}, "network": "allowlist", "write_roots": ["/tmp"],
        "limits": {"wall_seconds": 65, "cpu_seconds": null, "memory_bytes": null,
                   "max_processes": null, "output_bytes": 1_048_576},
    })
}

fn harness() -> Value {
    json!({
        "kind": "harness_change", "change": "7979a783-3202-4c37-81e0-5504bb5f6049",
        "content_digest": "a".repeat(64),
        "classification": {"ring": "ring2", "direction": "neutral", "kinds": ["skill"],
                            "executable": false, "adds_egress": [], "adds_secret_refs": [], "packages": []},
    })
}

#[test]
fn wire_discriminators_fields_and_risk_floors() {
    use RiskLevel::{L0Reasoning, L1Sandboxed, L2StrongIsolation, L3ExternalSideEffect};
    let cases = [
        (json!({"kind":"reason"}), L0Reasoning),
        (json!({"kind":"inspect","path":"/data"}), L1Sandboxed),
        (json!({"kind":"read_file","path":"/data"}), L1Sandboxed),
        (json!({"kind":"write_file","path":"/data"}), L1Sandboxed),
        (
            json!({"kind":"create_directory","path":"/data"}),
            L1Sandboxed,
        ),
        (
            json!({"kind":"move_file","source":"/src","destination":"/dst"}),
            L1Sandboxed,
        ),
        (json!({"kind":"delete_file","path":"/data"}), L1Sandboxed),
        (
            json!({"kind":"parse_untrusted_content","path":"/inbox"}),
            L2StrongIsolation,
        ),
        (execute(), L2StrongIsolation),
        (
            json!({"kind":"network_request","host":"docs.example","port":443}),
            L3ExternalSideEffect,
        ),
        (
            json!({"kind":"model_call","provider":"openai","model":"fixture","purpose":"plan"}),
            L3ExternalSideEffect,
        ),
        (
            json!({"kind":"system_change","key":"timezone"}),
            L3ExternalSideEffect,
        ),
        (
            json!({"kind":"package_change","manager":"apt","operation":"install","packages":["curl"]}),
            L3ExternalSideEffect,
        ),
        (harness(), L1Sandboxed),
        (
            json!({"kind":"external_call","service":"example","operation":"publish"}),
            L3ExternalSideEffect,
        ),
    ];
    for (mut wire, floor) in cases {
        let action: Action = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(&action).unwrap(), wire);
        assert_eq!(action.minimum_risk(), Some(floor));
        wire["unexpected"] = json!(true);
        assert!(
            serde_json::from_value::<Action>(wire.clone()).is_err(),
            "{wire}"
        );
    }
}

#[test]
fn classification_controls_the_harness_risk_floor() {
    use RiskLevel::{L1Sandboxed, L3ExternalSideEffect};
    for (ring, kind, floor) in [
        ("ring0", "skill", None),
        ("ring1", "policy_rule", Some(L3ExternalSideEffect)),
        ("ring2", "skill", Some(L1Sandboxed)),
    ] {
        let mut wire = harness();
        wire["classification"]["ring"] = json!(ring);
        wire["classification"]["kinds"] = json!([kind]);
        let action: Action = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(action.minimum_risk(), floor);
        for (field, value) in [
            ("executable", json!(true)),
            ("adds_egress", json!(["docs.example"])),
            ("adds_secret_refs", json!(["api_key"])),
            ("packages", json!(["curl"])),
        ] {
            let mut elevated = wire.clone();
            elevated["classification"][field] = value;
            if field == "packages" {
                elevated["classification"]["kinds"] = json!([kind, "package"]);
            }
            let action: Action = serde_json::from_value(elevated).unwrap();
            assert_eq!(action.minimum_risk(), floor.map(|_| L3ExternalSideEffect));
        }
    }
}

#[test]
fn invalid_execute_fields_and_reserved_environment_names_are_rejected() {
    for (field, invalid) in [
        ("cwd", json!("relative")),
        ("cwd", json!("/../../workspace")),
        ("write_roots", json!(["/tmp", "relative"])),
        ("program", json!("")),
        ("program", json!("./bin/ls")),
        ("program", json!("foo\u{0}bar")),
        ("args", json!(["a\u{0}b"])),
        ("env", json!({"mode":"minimal","vars":{}})),
        ("env", json!({"mode":"explicit","vars":{},"extra":true})),
        (
            "limits",
            json!({"wall_seconds":1,"output_bytes":1,"extra":true}),
        ),
    ] {
        let mut input = execute();
        input[field] = invalid;
        assert!(
            serde_json::from_value::<Action>(input.clone()).is_err(),
            "{input}"
        );
    }
    for key in [
        "ANDROMEDA_X",
        "lisa_PROXY",
        "proxy_prOxY",
        "LISA_X",
        "LD_X",
        "PATH",
        "HOME",
        "",
        "A=B",
    ] {
        let mut input = execute();
        input["env"] = json!({"mode":"explicit","vars":{key:"x"}});
        assert!(serde_json::from_value::<Action>(input).is_err(), "{key}");
    }
}

#[test]
fn host_and_package_names_are_validated() {
    for host in [
        "",
        "a/b",
        "example.test:80",
        ".test",
        "test..example",
        "127.1",
        "127.0.0.256",
        "a b",
    ] {
        assert!(
            serde_json::from_value::<Action>(
                json!({"kind":"network_request","host":host,"port":null})
            )
            .is_err(),
            "{host}"
        );
    }
    for host in [
        "localhost",
        "DoCs.Example.",
        "127.0.0.1",
        "::1",
        "2001:db8::1",
    ] {
        assert!(
            serde_json::from_value::<Action>(
                json!({"kind":"network_request","host":host,"port":443})
            )
            .is_ok(),
            "{host}"
        );
    }
    for packages in [
        json!([]),
        json!([""]),
        json!(["-name"]),
        json!(["a b"]),
        json!(["a".repeat(129)]),
    ] {
        assert!(serde_json::from_value::<Action>(json!({"kind":"package_change","manager":"npm","operation":"upgrade","packages":packages})).is_err());
    }
    assert!(serde_json::from_value::<Action>(json!({"kind":"package_change","manager":"npm","operation":"install","packages":["@org/a","clang++","a".repeat(128)]})).is_ok());
}

#[test]
fn change_digest_and_versioned_identity_are_validated() {
    for (field, invalid) in [
        ("content_digest", json!("A".repeat(64))),
        ("change", json!("wrong")),
    ] {
        let mut input = harness();
        input[field] = invalid;
        assert!(serde_json::from_value::<Action>(input).is_err());
    }
    let mut extra = harness();
    extra["classification"]["extra"] = json!(true);
    assert!(serde_json::from_value::<Action>(extra).is_err());
    assert_eq!(
        Action::ExternalCall {
            service: "bad:name".into(),
            operation: "send".into()
        }
        .validate(),
        Err(InvalidAction::Service)
    );
    assert!(
        Action::MoveFile {
            source: "/tmp".into(),
            destination: "bad".into()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn program_and_argument_bytes_use_the_same_budget() {
    let mut wire = execute();
    wire["program"] = json!("/bin/ls");
    wire["env"] = json!({"mode":"explicit", "vars":{"PROJECT_NAME":"m0"}});
    let remaining = MAX_ARGV_BYTES - "/bin/ls".len() - 2;
    wire["args"] = json!(["x".repeat(remaining)]);
    let mut action: Action = serde_json::from_value(wire).unwrap();
    if let Action::Execute { args, .. } = &mut action {
        args[0].push('x');
    }
    assert_eq!(action.validate(), Err(InvalidAction::ArgvTooLong));
    assert!(serde_json::from_value::<Action>(serde_json::to_value(&action).unwrap()).is_err());
    assert_eq!(
        serde_json::to_value(EnvPolicy::Minimal).unwrap(),
        json!({"mode":"minimal"})
    );
}
