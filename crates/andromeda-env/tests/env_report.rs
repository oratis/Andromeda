//! `EnvReport` wire format (T07 §4.2, §6).

use andromeda_env::report::{EnvReport, MAX_OBSERVED_CHARS, Reliability, Signal, Suggests};
use serde_json::Value;

fn golden() -> Value {
    serde_json::from_str(include_str!("golden/env_report.json")).unwrap()
}

#[test]
fn the_report_round_trips_the_golden() {
    let report: EnvReport = serde_json::from_value(golden()).unwrap();
    assert_eq!(serde_json::to_value(&report).unwrap(), golden());
    assert_eq!(report.digest().unwrap().len(), 64);
    // The digest is over canonical JSON, so key order does not matter.
    let reordered: EnvReport = serde_json::from_str(&golden().to_string()).unwrap();
    assert_eq!(reordered.digest().unwrap(), report.digest().unwrap());
}

#[test]
fn unknown_fields_are_rejected_at_every_level() {
    for pointer in [
        "",
        "/os",
        "/boundary",
        "/resources",
        "/resources/cgroup",
        "/kernel",
        "/kernel/userns",
        "/sandbox",
        "/sandbox/namespaces",
        "/identity",
        "/mounts/0",
        "/boundary/signals/0",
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
