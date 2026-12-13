//! The digest an approval binds to (T08 §4.5), from what is served: a
//! client holding only `GET /v2/changes/{id}` (or a change item's details)
//! computes the daemon's digest with [`DigestInput`] and [`change_digest`]
//! (release item 35, Track C's `approvals approve`). The vector in
//! `tests/golden/change_digest.json` was computed apart from this crate
//! (sorted keys, no whitespace, sha256); Track C's CLI test reads the same
//! file.

use andromeda_harness::change::{DigestInput, Proposal, change_digest};
use andromeda_harness::store::Digest;
use serde_json::{Value, json};

fn golden() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/change_digest.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn digest_of(served: &Value) -> String {
    serde_json::from_value::<DigestInput>(served.clone())
        .unwrap()
        .digest()
        .to_string()
}

#[test]
fn the_served_record_gives_the_golden_digest() {
    let g = golden();
    let expected = g["digest"].as_str().unwrap();
    assert_eq!(
        Digest::of(g["canonical"].as_str().unwrap().as_bytes()).as_str(),
        expected,
        "the vector's own canonical text"
    );
    assert_eq!(digest_of(&g["served"]), expected);
    assert_eq!(g["served"]["digest"], expected);
    // The free function, field by field, is the same.
    let input: DigestInput = serde_json::from_value(g["served"].clone()).unwrap();
    assert_eq!(
        change_digest(
            input.base_generation,
            input.proposer,
            &input.operations,
            &input.classification
        )
        .as_str(),
        expected
    );
}

/// One implementation: a proposal with the same fields seals to the same
/// digest.
#[test]
fn a_proposal_seals_to_the_same_digest() {
    let g = golden();
    let s = &g["served"];
    let mut proposal: Proposal = serde_json::from_value(json!({
        "base_generation": s["base_generation"],
        "proposer": s["proposer"],
        "title": s["title"],
        "rationale": s["rationale"],
        "session": s["session"],
        "rollback_to": null,
        "operations": s["operations"],
        "classification": s["classification"],
        "digest": "0".repeat(64),
    }))
    .unwrap();
    proposal.seal();
    assert_eq!(proposal.digest.as_str(), g["digest"].as_str().unwrap());
}

/// What is covered changes the digest; what is not (title, rationale,
/// session, state, a put's size, the order of `kinds` as sent: read typed,
/// they come back in their one order) does not.
#[test]
fn only_the_covered_fields_count() {
    let g = golden();
    let expected = g["digest"].as_str().unwrap().to_owned();
    let with = |edit: &dyn Fn(&mut Value)| {
        let mut served = g["served"].clone();
        edit(&mut served);
        digest_of(&served)
    };
    for same in [
        with(&|s| s["title"] = json!("another title")),
        with(&|s| s["rationale"] = json!("other")),
        with(&|s| s["session"] = Value::Null),
        with(&|s| s["state"] = json!("approved")),
        with(&|s| s["operations"][0]["size"] = json!(1)),
        with(&|s| {
            s["classification"]["kinds"] = json!(["model_route", "service"]);
        }),
    ] {
        assert_eq!(same, expected);
    }
    for other in [
        with(&|s| s["base_generation"] = json!(8)),
        with(&|s| s["proposer"] = json!("operator")),
        with(&|s| s["operations"][0]["mode"] = json!("0755")),
        with(&|s| s["operations"][1]["path"] = json!("services/web2.toml")),
        with(&|s| s["operations"][2]["domain"] = json!("andromeda")),
        with(&|s| {
            s["operations"][0]["sha256"] = json!("1".repeat(64));
        }),
        with(&|s| {
            let ops = s["operations"].as_array_mut().unwrap();
            ops.swap(0, 1);
        }),
        with(&|s| s["classification"]["executable"] = json!(false)),
        with(&|s| s["classification"]["packages"] = json!(["curl", "git"])),
        with(&|s| s["classification"]["adds_secret_refs"] = json!([])),
        with(&|s| s["classification"]["ring"] = json!("ring2")),
        with(&|s| s["classification"]["direction"] = json!("tighten")),
        with(&|s| {
            s["classification"]["kinds"] = json!(["service"]);
        }),
        with(&|s| {
            s["classification"]["adds_egress"] = json!(["api.example.com"]);
        }),
        with(&|s| {
            s["operations"][2] = json!({"op": "put", "domain": "lisa",
                "path": s["operations"][2]["path"], "mode": "0644",
                "sha256": "2".repeat(64), "size": 1});
        }),
        with(&|s| s["operations"][2]["path"] = json!("skills/日记 ete/SKILL.md")),
    ] {
        assert_ne!(other, expected);
    }
}
