use andromeda_core::{Budget, BudgetDimension, Usage};
use serde_json::{Value, json};

const FIELDS: [&str; 8] = [
    "uses",
    "requests",
    "tokens_in",
    "tokens_out",
    "cost_usd_micros",
    "wall_seconds",
    "cpu_seconds",
    "egress_bytes",
];

fn counters(value: u64) -> Value {
    Value::Object(
        FIELDS
            .into_iter()
            .map(|field| (field.to_owned(), json!(value)))
            .collect(),
    )
}

#[test]
fn complete_wire_objects_round_trip_without_losing_integer_precision() {
    let golden = json!({
        "uses": 1, "requests": 2, "tokens_in": 3, "tokens_out": 4,
        "cost_usd_micros": 9_007_199_254_740_993_u64, "wall_seconds": 6,
        "cpu_seconds": 7, "egress_bytes": u64::MAX,
    });
    let budget: Budget = serde_json::from_value(golden.clone()).unwrap();
    let usage: Usage = serde_json::from_value(golden.clone()).unwrap();
    assert_eq!(serde_json::to_value(budget).unwrap(), golden);
    assert_eq!(serde_json::to_value(usage).unwrap(), golden);
    let mut unlimited = counters(0);
    for field in FIELDS {
        unlimited[field] = Value::Null;
    }
    assert_eq!(serde_json::to_value(Budget::default()).unwrap(), unlimited);
    assert_eq!(
        serde_json::from_value::<Budget>(json!({})).unwrap(),
        Budget::default()
    );
    assert_eq!(
        serde_json::from_value::<Budget>(unlimited).unwrap(),
        Budget::default()
    );
    assert_eq!(serde_json::to_value(Usage::default()).unwrap(), counters(0));
}

#[test]
fn all_dimensions_enforce_the_boundary_and_have_exact_wire_names() {
    let mut finite = counters(0);
    for name in FIELDS {
        let dimension: BudgetDimension = serde_json::from_value(json!(name)).unwrap();
        assert_eq!(serde_json::to_value(dimension).unwrap(), json!(name));
        // Earlier exhausted dimensions are removed so each following one is observable.
        let budget: Budget = serde_json::from_value(finite.clone()).unwrap();
        assert_eq!(budget.exhausted_by(&Usage::default()), Some(dimension));
        finite[name] = Value::Null;

        let budget: Budget = serde_json::from_value(json!({name: 2})).unwrap();
        for (count, expected) in [(1, None), (2, Some(dimension)), (3, Some(dimension))] {
            let used: Usage = serde_json::from_value(counters(count)).unwrap();
            assert_eq!(budget.exhausted_by(&used), expected);
        }
    }
    let full: Usage = serde_json::from_value(counters(u64::MAX)).unwrap();
    assert_eq!(Budget::default().exhausted_by(&full), None);
    for invalid in [
        json!({"uses":null}),
        json!("Uses"),
        json!("unknown"),
        json!(0),
    ] {
        assert!(serde_json::from_value::<BudgetDimension>(invalid).is_err());
    }
}

#[test]
fn intersection_chooses_the_tighter_finite_limit_independently() {
    let a: Budget = serde_json::from_value(json!({
        "requests":7, "tokens_in":3, "tokens_out":11, "cost_usd_micros":u64::MAX,
        "wall_seconds":3, "cpu_seconds":1,
    }))
    .unwrap();
    let b: Budget = serde_json::from_value(json!({
        "uses":0, "tokens_in":8, "tokens_out":2, "cost_usd_micros":5,
        "wall_seconds":3, "cpu_seconds":0,
    }))
    .unwrap();
    let expected: Budget = serde_json::from_value(json!({
        "uses":0, "requests":7, "tokens_in":3, "tokens_out":2, "cost_usd_micros":5,
        "wall_seconds":3, "cpu_seconds":0, "egress_bytes":null,
    }))
    .unwrap();
    assert_eq!(a.intersect(&b), expected);
    assert_eq!(b.intersect(&a), expected);
    assert_eq!(a.intersect(&Budget::default()), a);
    assert_eq!(a.intersect(&a), a);
}

#[test]
fn saturation_never_wraps_or_affects_adjacent_counters() {
    let delta: Usage = serde_json::from_value(counters(2)).unwrap();
    for name in FIELDS {
        let mut initial = counters(5);
        initial[name] = json!(u64::MAX - 1);
        let initial: Usage = serde_json::from_value(initial).unwrap();
        let added = initial.saturating_add(&delta);
        let mut expected = counters(7);
        expected[name] = json!(u64::MAX);
        assert_eq!(serde_json::to_value(&added).unwrap(), expected);
        let cap: Budget = serde_json::from_value(json!({name:u64::MAX})).unwrap();
        let dimension = serde_json::from_value(json!(name)).unwrap();
        assert_eq!(cap.exhausted_by(&added), Some(dimension));
        assert_eq!(added.saturating_add(&Usage::default()), added);
    }
}

#[test]
fn malformed_wire_values_are_rejected_without_defaulting() {
    for bad in [
        "null",
        "[1,2,3,4,5,6,7,8]",
        r#"{"uses":null,"uses":1}"#,
        r#"{"uses":18446744073709551616}"#,
    ] {
        assert!(serde_json::from_str::<Budget>(bad).is_err(), "{bad}");
        assert!(serde_json::from_str::<Usage>(bad).is_err(), "{bad}");
    }
    for bad in [json!(1.0), json!("1"), json!(-1), json!(false)] {
        let mut doc = counters(0);
        doc["uses"] = bad;
        assert!(serde_json::from_value::<Budget>(doc.clone()).is_err());
        assert!(serde_json::from_value::<Usage>(doc).is_err());
    }
    let mut doc = counters(0);
    doc["unknown"] = json!(0);
    assert!(serde_json::from_value::<Budget>(doc.clone()).is_err());
    assert!(serde_json::from_value::<Usage>(doc).is_err());
    for name in FIELDS {
        let mut doc = counters(0);
        doc.as_object_mut().unwrap().remove(name);
        assert!(serde_json::from_value::<Usage>(doc.clone()).is_err());
        doc[name] = Value::Null;
        assert!(serde_json::from_value::<Usage>(doc).is_err());
    }
}
