use andromeda_core::{AuditRecord, TaintKind, TaintSource, TaintState, audit};
use chrono::{TimeZone, Utc};
use serde_json::{Value, json};

fn source(reference: String) -> TaintSource {
    TaintSource {
        kind: TaintKind::Repository,
        reference,
        call: None,
        at: Utc.with_ymd_and_hms(2026, 12, 4, 2, 3, 4).unwrap(),
    }
}

#[test]
fn retained_provenance_is_monotone_and_deduplicated() {
    let mut parent = TaintState::default();
    assert!(!parent.is_tainted());
    let first = source("a".into());
    parent.record(first.clone()).unwrap();
    parent
        .record(TaintSource {
            at: Utc::now(),
            ..first
        })
        .unwrap();
    let mut child = parent.clone();
    for n in 1..=65 {
        child.record(source(n.to_string())).unwrap();
    }
    assert_eq!(child.sources().len(), 64);
    assert_eq!(child.dropped(), 2);
    assert_eq!(parent.sources().len(), 1);
    assert_eq!(parent.dropped(), 0);
    assert_eq!(
        serde_json::to_value(&parent).unwrap(),
        json!({
            "sources":[{"kind":"repository","reference":"a","call":null,"at":"2026-12-04T02:03:04Z"}],"dropped":0
        })
    );
    let mut stored = serde_json::to_value(child).unwrap();
    stored["dropped"] = json!(u64::MAX);
    let mut full: TaintState = serde_json::from_value(stored).unwrap();
    full.record(source("new".into())).unwrap();
    assert_eq!(full.dropped(), u64::MAX);
}

#[test]
fn stored_provenance_is_bounded_and_strict() {
    let s = source("值".repeat(256));
    assert!(serde_json::from_value::<TaintSource>(serde_json::to_value(&s).unwrap()).is_ok());
    let large = source("值".repeat(257));
    assert!(TaintState::default().record(large.clone()).is_err());
    assert!(serde_json::from_value::<TaintSource>(serde_json::to_value(large).unwrap()).is_err());
    assert!(serde_json::from_value::<TaintState>(json!({"sources":[s,s],"dropped":0})).is_err());
    let oversized: Vec<_> = (0..65).map(|n| source(n.to_string())).collect();
    assert!(
        serde_json::from_value::<TaintState>(json!({"sources":oversized,"dropped":0})).is_err()
    );
    assert!(serde_json::from_value::<TaintKind>(json!({"web":null})).is_err());
}

fn record() -> Value {
    json!({"v":1,"seq":1,"ts":"2026-12-04T02:03:04Z","prev":audit::GENESIS_HASH,
        "kind":"call.authorized","principal":"harness","session":null,"call":null,
        "change":null,"generation":null,"summary":"未评级","data":{"effect":"deny","risk":null}})
}

#[test]
fn audit_wire_round_trips_unrated_decisions_and_keeps_future_event_names() {
    let input = record();
    let parsed: AuditRecord = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), input);
    let mut future = input;
    future["kind"] = json!("extension.event");
    future["summary"] = json!("字".repeat(200));
    assert!(serde_json::from_value::<AuditRecord>(future).is_ok());
    for (key, value) in [
        ("seq", json!(0)),
        ("v", json!(2)),
        ("prev", json!("a".repeat(64))),
        ("prev", json!("G".repeat(64))),
        ("summary", json!("字".repeat(201))),
        ("unexpected", json!(true)),
    ] {
        let mut bad = record();
        bad[key] = value;
        assert!(serde_json::from_value::<AuditRecord>(bad).is_err(), "{key}");
    }
}

#[test]
fn predecessor_uses_exact_bytes_with_only_the_terminating_lf_removed() {
    let original = "{ \"b\":2, \"a\":\"值\" }";
    let expected = "512bda15901e5d6a2af6f467c1e6c354d2eb92ac0df802d667e98d2eaf00882f";
    assert_eq!(audit::previous_line_hash(original.as_bytes()), expected);
    assert_eq!(
        audit::previous_line_hash(format!("{original}\n").as_bytes()),
        expected
    );
    assert_ne!(
        audit::previous_line_hash(format!("{original}\r\n").as_bytes()),
        expected
    );
    assert_ne!(
        audit::previous_line_hash(r#"{"a":"值","b":2}"#.as_bytes()),
        expected
    );
}

#[test]
fn audit_and_taint_wire_records_require_named_fields() {
    let row = record();
    let positional: Vec<_> = [
        "v",
        "seq",
        "ts",
        "prev",
        "kind",
        "principal",
        "session",
        "call",
        "change",
        "generation",
        "summary",
        "data",
    ]
    .iter()
    .map(|k| row[*k].clone())
    .collect();
    assert!(serde_json::from_value::<AuditRecord>(Value::Array(positional)).is_err());
    assert!(serde_json::from_value::<TaintState>(json!([[], 0])).is_err());
    assert!(
        serde_json::from_value::<TaintSource>(json!(["web", "url", null, "2026-12-04T02:03:04Z"]))
            .is_err()
    );
}
