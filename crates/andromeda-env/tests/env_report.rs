//! `EnvReport` wire format (T07 §4.2, §6).

use andromeda_env::report::{EnvReport, MAX_OBSERVED_CHARS, Reliability, Signal, Suggests};
use serde_json::{Value, json};

fn golden() -> Value {
    serde_json::from_str(include_str!("golden/env_report.json")).unwrap()
}

fn digest(value: Value) -> String {
    serde_json::from_value::<EnvReport>(value)
        .unwrap()
        .digest()
        .unwrap()
}

#[test]
fn the_report_round_trips_the_golden() {
    let report: EnvReport = serde_json::from_value(golden()).unwrap();
    assert_eq!(serde_json::to_value(&report).unwrap(), golden());
}

/// `report_digest` goes into the audit log, so its value is locked.
#[test]
fn the_digest_covers_every_fact_but_the_collection_time() {
    let expected = "07d97351186257b1625ba7a0bb9ac336ef07ee28d7d15bc187ed51b01a1699f2";
    assert_eq!(digest(golden()), expected);

    // Sets are canonical: the order features arrive in does not matter.
    let mut reordered = golden();
    reordered["sandbox"]["features"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_ne!(reordered, golden());
    assert_eq!(digest(reordered), expected);

    // Recollecting the same facts later gives the same digest.
    let mut later = golden();
    later["collected_at"] = json!("2027-01-01T00:00:00Z");
    assert_eq!(digest(later), expected);

    for (pointer, replacement) in [
        ("/platform", json!("freebsd")),
        ("/os/kernel_release", Value::Null),
        ("/boundary/detected", json!("vm")),
        ("/boundary/signals", json!([])),
        ("/resources/memory_limit_bytes", json!(1)),
        ("/resources/cgroup/chain/0/cpu_max", json!("max 100000")),
        ("/kernel/kvm_present", Value::Null),
        ("/sandbox", Value::Null),
        ("/harness_attestation", Value::Null),
        ("/egress_proxy_running", json!(false)),
        ("/mounts/1/reliability", Value::Null),
        ("/identity/kernel_uid", Value::Null),
        ("/notes", json!(["x"])),
    ] {
        let mut changed = golden();
        *changed.pointer_mut(pointer).unwrap() = replacement;
        assert_ne!(digest(changed), expected, "digest omitted {pointer}");
    }
}

#[test]
fn unknown_values_are_null_not_a_guess() {
    let mut value = golden();
    value["identity"]["kernel_uid"] = Value::Null;
    value["kernel"]["kvm_present"] = Value::Null;
    value["mounts"][1]["reliability"] = Value::Null;
    let report: EnvReport = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(report.identity.kernel_uid, None);
    assert_eq!(report.kernel.kvm_present, None);
    let mounts = report.mounts.as_deref().unwrap();
    assert_eq!(mounts[1].reliability, None);
    assert_eq!(mounts[0].reliability, Some(Reliability::High));
    assert_eq!(serde_json::to_value(&report).unwrap(), value);

    // An unreadable mount table is null, which is not an empty one.
    value["mounts"] = Value::Null;
    let report: EnvReport = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(report.mounts, None);
    assert_eq!(serde_json::to_value(&report).unwrap(), value);
    let mut empty = value;
    empty["mounts"] = json!([]);
    assert_ne!(digest(empty), report.digest().unwrap());
}

#[test]
fn unknown_fields_are_rejected_at_every_level() {
    for pointer in [
        "",
        "/os",
        "/boundary",
        "/boundary/signals/0",
        "/resources",
        "/resources/cgroup",
        "/resources/cgroup/chain/0",
        "/kernel",
        "/kernel/userns",
        "/sandbox",
        "/sandbox/namespaces",
        "/harness_attestation",
        "/mounts/0",
        "/identity",
    ] {
        let mut value = golden();
        value
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), Value::Bool(true));
        assert!(
            serde_json::from_value::<EnvReport>(value).is_err(),
            "{pointer}"
        );
    }
}

#[test]
fn observed_values_are_truncated() {
    let long = "x".repeat(500);
    let signal = Signal::new("dmi_vm_vendor", &long, Suggests::Vm, Reliability::High);
    assert_eq!(signal.observed.chars().count(), MAX_OBSERVED_CHARS);
}
