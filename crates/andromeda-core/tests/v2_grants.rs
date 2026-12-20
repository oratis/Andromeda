use std::path::PathBuf;

use andromeda_core::{Action, Coverage, Grant, Resource};
use serde_json::{Value, json};

const UUID: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";

fn wire(resource: Value) -> Value {
    let mut value = json!({
        "id": UUID, "issued_to": "harness", "session": UUID, "issued_at": "2026-01-01T00:00:00Z",
        "expires_at": null, "confirmation": "once_per_session",
        "budget": {"uses": 1, "requests":null, "tokens_in":null, "tokens_out":null,
            "cost_usd_micros":null, "wall_seconds":null, "cpu_seconds":null, "egress_bytes":null},
        "source": {"from":"generation", "generation":1},
        "signature":{"key_id":"0102030405060708", "sig":"ab".repeat(64)}
    });
    value["resource"] = resource;
    value
}

fn grant(resource: Value) -> Grant {
    let value = wire(resource);
    let grant: Grant = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&grant).unwrap(), value);
    grant
}

fn action(value: Value) -> Action {
    serde_json::from_value(value).unwrap()
}

#[test]
fn checked_grant_and_resource_wire() {
    let file = json!({"type":"files","root":"/work","access":"read"});
    let mut value = wire(file.clone());
    value.as_object_mut().unwrap().remove("signature");
    assert!(serde_json::from_value::<Grant>(value).is_err());
    for (key, invalid) in [
        ("id", json!(UUID.to_uppercase())),
        ("issued_to", json!("unknown")),
        ("signature", Value::Null),
        ("signature", json!({"key_id":"untrusted"})),
        ("other", json!(1)),
        ("budget", json!({"calls":3})),
        ("budget", json!({"uses":-1})),
        ("confirmation", json!("sometimes")),
        ("source", json!({"from":"operator","generation":1})),
        ("source", json!({"from":"approval","approval":"bad"})),
    ] {
        let mut value = wire(file.clone());
        value[key] = invalid;
        assert!(serde_json::from_value::<Grant>(value).is_err(), "{key}");
    }
    for bad in [
        json!({"type":"files","root":"relative","access":"read"}),
        json!({"type":"files","root":"/","access":"read","wildcard":true}),
        json!({"type":"exec","programs":["git"],"cwd_roots":["/work"],"network":"none"}),
        json!({"type":"exec","programs":{"any":null},"cwd_roots":["/work"],"network":"none"}),
        json!({"type":"exec","programs":{"list":["../bin/git"]},"cwd_roots":["/work"],"network":"none"}),
        json!({"type":"exec","programs":"any","cwd_roots":["/../"],"network":"none"}),
        json!({"type":"model","provider":"local","models":["abc*x"]}),
        json!({"type":"package","manager":"apt","names":["git"]}),
    ] {
        assert!(
            serde_json::from_value::<Resource>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn file_coverage_checks_each_access_and_component() {
    let read = grant(json!({"type":"files","root":"/work","access":"read"}));
    let write = grant(json!({"type":"files","root":"/work","access":"write"}));
    for kind in ["inspect", "read_file", "parse_untrusted_content"] {
        let a = action(json!({"kind":kind,"path":"/work/project"}));
        assert_eq!(read.covers(&a), Coverage::Covered);
        assert_ne!(write.covers(&a), Coverage::Covered);
    }
    for kind in ["write_file", "create_directory", "delete_file"] {
        let a = action(json!({"kind":kind,"path":"/work/project"}));
        assert_eq!(write.covers(&a), Coverage::Covered);
        assert_ne!(read.covers(&a), Coverage::Covered);
    }
    for path in ["/workspace", "/work/../unrelated"] {
        assert_ne!(
            read.covers(&action(json!({"kind":"read_file","path":path}))),
            Coverage::Covered
        );
    }
    for (destination, covered) in [("/work/b", true), ("/other/b", false)] {
        let a = action(json!({"kind":"move_file","source":"/work/a","destination":destination}));
        assert_eq!(write.covers(&a) == Coverage::Covered, covered);
    }
}

#[test]
fn exec_requires_matching_program_working_directory_and_network_ceiling() {
    let g = grant(
        json!({"type":"exec","programs":{"list":["/usr/bin/git","cargo"]},"cwd_roots":["/work"],"network":"gateway_only"}),
    );
    let exec = |program, cwd, network| {
        action(json!({"kind":"execute","program":program,"args":[],
        "env":{"mode":"minimal"},"cwd":cwd,"network":network,"write_roots":[],
        "limits":{"wall_seconds":30,"output_bytes":8192}}))
    };
    assert_eq!(
        g.covers(&exec("/usr/bin/git", "/work/src", "none")),
        Coverage::Covered
    );
    assert_ne!(
        g.covers(&exec("/tmp/git", "/work", "none")),
        Coverage::Covered
    );
    assert_ne!(
        g.covers(&exec("/usr/bin/git", "/other", "none")),
        Coverage::Covered
    );
    assert_ne!(
        g.covers(&exec("/usr/bin/git", "/work", "allowlist")),
        Coverage::Covered
    );
    assert_ne!(g.covers(&exec("cargo", "/work", "none")), Coverage::Covered);
    let resolve = |name: &str| (name == "cargo").then(|| PathBuf::from("/opt/rust/bin/cargo"));
    assert_eq!(
        g.covers_with_program_resolver(&exec("cargo", "/work", "gateway_only"), resolve),
        Coverage::Covered
    );
    assert_ne!(
        g.covers_with_program_resolver(&exec("/tmp/cargo", "/work", "none"), resolve),
        Coverage::Covered
    );
    let any = grant(json!({"type":"exec","programs":"any","cwd_roots":["/work"],"network":"full"}));
    assert_eq!(
        any.covers(&exec("cargo", "/work", "full")),
        Coverage::Covered
    );
}

#[test]
fn network_model_setting_and_external_service_scopes() {
    let network = grant(
        json!({"type":"network","host":{"match":"exact","host":"api.example.org"},"port":443}),
    );
    let req = |port| action(json!({"kind":"network_request","host":"API.example.org","port":port}));
    assert_eq!(network.covers(&req(Some(443))), Coverage::Covered);
    assert_ne!(network.covers(&req(None)), Coverage::Covered);

    let models = grant(json!({"type":"model","provider":"acme","models":["claude-*","exact"]}));
    let req = |provider, model| {
        action(json!({"kind":"model_call","provider":provider,"model":model,"purpose":"chat"}))
    };
    assert_eq!(models.covers(&req("acme", "claude-3")), Coverage::Covered);
    assert_eq!(models.covers(&req("acme", "exact")), Coverage::Covered);
    assert_ne!(models.covers(&req("acme", "exact-2")), Coverage::Covered);
    assert_ne!(models.covers(&req("other", "claude-3")), Coverage::Covered);

    let setting = grant(json!({"type":"system_setting","key":"locale"}));
    assert_eq!(
        setting.covers(&action(json!({"kind":"system_change","key":"locale"}))),
        Coverage::Covered
    );
    assert_ne!(
        setting.covers(&action(json!({"kind":"system_change","key":"network"}))),
        Coverage::Covered
    );

    for (op, allowed) in [("reply", true), ("purchase", false), ("credential", false)] {
        let external = grant(json!({"type":"external_service","service":"chat","operation":op}));
        for (target, expected) in [("chat", allowed), ("different", false)] {
            let a = action(json!({"kind":"external_call","service":target,"operation":op}));
            assert_eq!(external.covers(&a) == Coverage::Covered, expected);
        }
    }
    let secret = grant(json!({"type":"secret","name":"api_key"}));
    for a in [
        req("acme", "exact"),
        action(json!({"kind":"read_file","path":"/secrets/api_key"})),
        action(json!({"kind":"reason"})),
    ] {
        assert_eq!(secret.covers(&a), Coverage::NotApplicable);
    }
}

#[test]
fn harness_scope_never_covers_ring_zero_or_new_kinds() {
    let change = |ring, kinds: Vec<&str>, executable| {
        action(json!({"kind":"harness_change",
        "change":UUID,"content_digest":"ab".repeat(32),
        "classification":{"ring":ring,"direction":"neutral","kinds":kinds,"executable":executable,
        "adds_egress":[],"adds_secret_refs":[],"packages":[]}}))
    };
    let g = grant(
        json!({"type":"harness","max_ring":"ring2","kinds":["memory","schedule"],"allow_executable":false}),
    );
    assert_eq!(
        g.covers(&change("ring2", vec!["memory", "schedule"], false)),
        Coverage::Covered
    );
    for a in [
        change("ring1", vec!["memory", "harness_param"], false),
        change("ring0", vec!["memory"], false),
        change("ring2", vec!["tool"], false),
        change("ring2", vec!["memory"], true),
    ] {
        assert_ne!(g.covers(&a), Coverage::Covered);
    }
    let edit = grant(
        json!({"type":"harness","max_ring":"ring1","kinds":["tool","policy_rule"],"allow_executable":true}),
    );
    assert_eq!(
        edit.covers(&change("ring1", vec!["tool", "policy_rule"], true)),
        Coverage::Covered
    );
    assert_eq!(
        edit.covers(&change("ring2", vec!["tool"], true)),
        Coverage::Covered
    );
    assert_ne!(
        edit.covers(&change("ring0", vec!["tool"], true)),
        Coverage::Covered
    );
}

#[test]
fn grant_scalar_enums_require_strings_and_keep_signed_spelling() {
    for access in ["read", "write", "read_write"] {
        for confirm in ["never", "once_per_session", "always"] {
            let mut value = wire(json!({"type":"files","root":"/work","access":access}));
            value["confirmation"] = json!(confirm);
            let parsed: Grant = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), value);

            let mut invalid = value.clone();
            invalid["confirmation"] = json!({confirm:null});
            assert!(serde_json::from_value::<Grant>(invalid).is_err());
            value["resource"]["access"] = json!({access:null});
            assert!(serde_json::from_value::<Grant>(value).is_err());
        }
    }
    // v1's separate access parser and its signed enum spelling are unchanged.
    let legacy =
        serde_json::from_value::<andromeda_core::v1::FileAccess>(json!({"read":null})).unwrap();
    assert_eq!(serde_json::to_value(legacy).unwrap(), json!("read"));
}

#[test]
fn execution_and_extra_write_roots_require_separate_coverage_units() {
    let exec =
        grant(json!({"type":"exec","programs":"any","cwd_roots":["/work"],"network":"none"}));
    let files = grant(json!({"type":"files","root":"/extra","access":"write"}));
    let a = action(
        json!({"kind":"execute","program":"/bin/true","args":[],"cwd":"/work/sub",
        "env":{"mode":"minimal"},"network":"none","write_roots":["/extra/a", "/extra2/b"],
        "limits":{"wall_seconds":10,"output_bytes":100}}),
    );
    let units = a.coverage_units();
    assert_eq!(units.len(), 3);
    assert_eq!(exec.covers(&units[0]), Coverage::Covered);
    assert_eq!(exec.covers(&units[1]), Coverage::NotApplicable);
    assert_eq!(files.covers(&units[1]), Coverage::Covered);
    assert_ne!(files.covers(&units[2]), Coverage::Covered);
    assert_eq!(exec.covers(&units[2]), Coverage::NotApplicable);
}

#[test]
fn package_coverage_requires_manager_every_name_and_operation() {
    let g = grant(
        json!({"type":"package","manager":"apt","names":["git","make"],"operations":["install","upgrade"]}),
    );
    let request = |manager, operation, packages: Vec<&str>| {
        action(
            json!({"kind":"package_change","manager":manager,"operation":operation,"packages":packages}),
        )
    };
    let install = request("apt", "install", vec!["git", "make"]);
    assert_eq!(g.covers(&install), Coverage::Covered);
    assert_eq!(
        g.covers(&request("apt", "upgrade", vec!["make"])),
        Coverage::Covered
    );
    for denied in [
        request("apt", "remove", vec!["git"]),
        request("apt", "install", vec!["git", "other"]),
        request("apt", "install", vec!["Git"]),
        request("npm", "install", vec!["git"]),
    ] {
        assert_ne!(g.covers(&denied), Coverage::Covered);
    }

    let wildcard =
        grant(json!({"type":"package","manager":"apt","names":["*"],"operations":["install"]}));
    assert_eq!(wildcard.covers(&install), Coverage::Covered);
    assert_ne!(
        wildcard.covers(&request("apt", "remove", vec!["git"])),
        Coverage::Covered
    );

    let resource =
        json!({"type":"package","manager":"other","names":["*"],"operations":["remove"]});
    let req = request("other", "remove", vec!["git"]);
    for (source, allowed) in [
        (json!({"from":"operator"}), true),
        (json!({"from":"generation","generation":7}), false),
        (json!({"from":"approval","approval":UUID}), false),
    ] {
        let mut value = wire(resource.clone());
        value["source"] = source;
        let g: Grant = serde_json::from_value(value).unwrap();
        assert_eq!(g.covers(&req) == Coverage::Covered, allowed);
    }
}

#[test]
fn package_scope_rejects_ambiguous_inputs_and_canonicalizes_operation_order() {
    let resource =
        |ops: Value| json!({"type":"package","manager":"apt","names":["git"],"operations":ops});
    let a: Grant =
        serde_json::from_value(wire(resource(json!(["upgrade", "install", "remove"])))).unwrap();
    let b: Grant =
        serde_json::from_value(wire(resource(json!(["remove", "upgrade", "install"])))).unwrap();
    assert_eq!(a, b);
    assert_eq!(
        serde_json::to_vec(&a).unwrap(),
        serde_json::to_vec(&b).unwrap()
    );
    assert_eq!(
        serde_json::to_value(&a.resource).unwrap()["operations"],
        json!(["install", "remove", "upgrade"])
    );
    for bad in [
        Value::Null,
        json!("install"),
        json!([]),
        json!(["install", "install"]),
        json!(["uninstall"]),
        json!(["Install"]),
        json!([{"install":null}]),
    ] {
        assert!(
            serde_json::from_value::<Resource>(resource(bad.clone())).is_err(),
            "{bad}"
        );
    }
    for names in [
        json!([]),
        json!(["git", "*"]),
        json!(["git*"]),
        json!(["bad/name???"]),
    ] {
        let mut value = resource(json!(["install"]));
        value["names"] = names;
        assert!(serde_json::from_value::<Resource>(value).is_err());
    }
}

/// T03-17 (#398 architecture review): `Grant.budget` is boxed in memory and
/// its wire is what `Option<Budget>` gave: the field is always written, as
/// `null` for none (the struct never skipped it); `null` and a missing
/// field read as none; a budget round-trips byte for byte.
#[test]
fn a_boxed_grant_budget_keeps_the_wire_of_option_budget() {
    let with: Grant =
        serde_json::from_value(wire(json!({"type": "secret", "name": "api_key"}))).unwrap();
    assert_eq!(with.budget.as_deref().and_then(|b| b.uses), Some(1));
    let mut none = with.clone();
    none.budget = None;
    for (grant, field) in [
        (&with, r#""budget":{"uses":1,"#),
        (&none, r#""budget":null,"#),
    ] {
        let text = serde_json::to_string(grant).unwrap();
        assert!(text.contains(field), "{text}");
        let back: Grant = serde_json::from_str(&text).unwrap();
        assert_eq!(&back, grant);
        assert_eq!(serde_json::to_string(&back).unwrap(), text);
    }
    let mut missing = serde_json::to_value(&with).unwrap();
    missing.as_object_mut().unwrap().remove("budget");
    let back: Grant = serde_json::from_value(missing).unwrap();
    assert_eq!(back, none);
    // The box is transparent to serde either way.
    let budget = with.budget.as_deref().unwrap().clone();
    assert_eq!(
        serde_json::to_value(Some(Box::new(budget.clone()))).unwrap(),
        serde_json::to_value(Some(budget)).unwrap()
    );
}

/// #492 review: one default port per scheme, for the gate, the egress
/// proxy and policy alike.
#[test]
fn a_schemes_default_port_is_its_well_known_one() {
    use andromeda_core::default_port;
    assert_eq!(default_port("http"), Some(80));
    assert_eq!(default_port("https"), Some(443));
    assert_eq!(default_port("HTTPS"), Some(443));
    assert_eq!(default_port("ftp"), None);
    assert_eq!(default_port(""), None);
}
