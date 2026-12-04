//! T01-10: rings, kinds, directions and self-consistent classifications.

use andromeda_core::{
    Action, ChangeClassification, ChangeDirection, HarnessKind, InvalidClassification, Ring,
};
use serde_json::{Value, json};

#[test]
fn every_kind_has_its_locked_ring() {
    use HarnessKind::*;
    let table = [
        (Tool, Ring::Ring2),
        (Skill, Ring::Ring2),
        (Agent, Ring::Ring2),
        (Hook, Ring::Ring2),
        (Memory, Ring::Ring2),
        (Schedule, Ring::Ring2),
        (Channel, Ring::Ring2),
        (UiPanel, Ring::Ring2),
        (Service, Ring::Ring2),
        (Package, Ring::Ring2),
        (ModelProvider, Ring::Ring1),
        (ModelRoute, Ring::Ring1),
        (PolicyRule, Ring::Ring1),
        (HarnessParam, Ring::Ring1),
        (LisaConfig, Ring::Ring2),
    ];
    for (kind, ring) in table {
        assert_eq!(kind.ring(), ring, "{kind:?}");
    }
}

#[test]
fn innermost_and_combine_are_locked_matrices() {
    use ChangeDirection::{Loosen, Neutral, Tighten};
    use Ring::{Ring0, Ring1, Ring2};
    for (a, b, inner) in [
        (Ring0, Ring0, Ring0),
        (Ring0, Ring1, Ring0),
        (Ring0, Ring2, Ring0),
        (Ring1, Ring1, Ring1),
        (Ring1, Ring2, Ring1),
        (Ring2, Ring2, Ring2),
    ] {
        assert_eq!(Ring::innermost(a, b), inner);
        assert_eq!(Ring::innermost(b, a), inner);
    }
    for (a, b, out) in [
        (Neutral, Neutral, Neutral),
        (Neutral, Tighten, Tighten),
        (Tighten, Tighten, Tighten),
        (Neutral, Loosen, Loosen),
        (Tighten, Loosen, Loosen),
        (Loosen, Loosen, Loosen),
    ] {
        assert_eq!(ChangeDirection::combine(a, b), out);
        assert_eq!(ChangeDirection::combine(b, a), out);
    }
}

fn classification(v: Value) -> ChangeClassification {
    serde_json::from_value(v).unwrap()
}

fn base() -> Value {
    json!({"ring":"ring2","direction":"neutral","kinds":["tool"],"executable":true,
      "adds_egress":["api.github.com", ".example.org"],"adds_secret_refs":["github_token"],"packages":[]})
}

#[test]
fn classifications_must_be_self_consistent() {
    assert_eq!(classification(base()).validate(), Ok(()));
    let mut ring1 = base();
    ring1["kinds"] = json!(["tool", "policy_rule"]);
    ring1["ring"] = json!("ring1");
    assert_eq!(classification(ring1.clone()).validate(), Ok(()));
    // Ring 0 is accepted as a shape; policy refuses it.
    let mut ring0 = base();
    ring0["ring"] = json!("ring0");
    assert_eq!(classification(ring0).validate(), Ok(()));
    for (field, value, error) in [
        ("kinds", json!([]), InvalidClassification::NoKinds),
        ("ring", json!("ring1"), InvalidClassification::Ring),
        ("packages", json!(["curl"]), InvalidClassification::Packages),
        (
            "adds_egress",
            json!(["host:443"]),
            InvalidClassification::Egress,
        ),
        ("adds_egress", json!(["."]), InvalidClassification::Egress),
        (
            "adds_egress",
            json!(["https://x.org/a"]),
            InvalidClassification::Egress,
        ),
    ] {
        let mut v = base();
        v[field] = value;
        assert_eq!(classification(v).validate(), Err(error), "{field}");
    }
    // A self-reported Ring 2 that touches a Ring 1 kind is inconsistent.
    ring1["ring"] = json!("ring2");
    assert_eq!(
        classification(ring1).validate(),
        Err(InvalidClassification::Ring)
    );
    let mut packages = base();
    packages["kinds"] = json!(["package"]);
    packages["packages"] = json!(["curl", "-rf"]);
    assert_eq!(
        classification(packages).validate(),
        Err(InvalidClassification::Packages)
    );
}

#[test]
fn a_harness_change_with_an_inconsistent_classification_is_an_invalid_action() {
    let mut classification = base();
    classification["ring"] = json!("ring1");
    let wire = json!({"kind":"harness_change","change":"7979a783-3202-4c37-81e0-5504bb5f6049",
      "content_digest":"a".repeat(64),"classification":classification});
    assert!(serde_json::from_value::<Action>(wire).is_err());
}

#[test]
fn the_classification_wire_shape_is_locked() {
    let c = classification(base());
    assert_eq!(
        serde_json::to_string(&c).unwrap(),
        r#"{"ring":"ring2","direction":"neutral","kinds":["tool"],"executable":true,"adds_egress":["api.github.com",".example.org"],"adds_secret_refs":["github_token"],"packages":[]}"#
    );
    let mut extra = base();
    extra["note"] = json!("x");
    assert!(serde_json::from_value::<ChangeClassification>(extra).is_err());
}
