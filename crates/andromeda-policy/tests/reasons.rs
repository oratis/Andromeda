//! T02-4: the reason code registry is locked against T02 §4.8.

use andromeda_core::{Decision, Effect};
use andromeda_policy::ReasonCode;
use serde_json::json;

const T02: &str = include_str!("../../../docs/v0.2/dev/T02-policy.md");

/// (code, effect) in registry order. Changing this list is a wire change.
const LOCKED: &[(&str, &str)] = &[
    ("stopped", "deny"),
    ("principal_mismatch", "deny"),
    ("envelope_expired", "deny"),
    ("envelope_stale", "deny"),
    ("unsupported_call_shape", "deny"),
    ("invalid_action", "deny"),
    ("mode_read_only", "deny"),
    ("ring0_immutable", "deny"),
    ("deny_rule", "deny"),
    ("human_only", "deny"),
    ("no_grant", "deny"),
    ("grant_expired", "deny"),
    ("budget_exhausted", "deny"),
    ("posture_violation", "deny"),
    ("classification_mismatch", "deny"),
    ("generation_conflict", "deny"),
    ("approval_denied", "deny"),
    ("approval_expired", "deny"),
    ("session_closed", "deny"),
    ("too_many_pending", "deny"),
    ("grant_required", "ask"),
    ("needs_confirmation", "ask"),
    ("mode_ask_mutating", "ask"),
    ("tainted_session", "ask"),
    ("ring1_loosen", "ask"),
    ("executable_content", "ask"),
    ("adds_egress", "ask"),
    ("adds_secret_ref", "ask"),
    ("adds_package", "ask"),
    ("removes_default_route", "ask"),
    ("egress_not_enforced", "ask"),
    ("tool_program_exposed", "ask"),
    ("approval_pending", "ask"),
    ("approval_stale", "ask"),
    ("approved", "allow"),
    ("confirmed_this_session", "allow"),
    ("operator_proposed", "allow"),
];

fn effect_name(effect: Effect) -> String {
    serde_json::to_value(effect)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn the_registry_order_codes_and_effects_are_locked() {
    let actual: Vec<_> = ReasonCode::ALL
        .iter()
        .map(|c| (c.as_str(), effect_name(c.effect())))
        .collect();
    let expected: Vec<_> = LOCKED.iter().map(|(c, e)| (*c, (*e).to_owned())).collect();
    assert_eq!(actual, expected);
    for code in ReasonCode::ALL {
        assert_eq!(ReasonCode::from_code(code.as_str()), Some(*code));
        assert_eq!(code.to_string(), code.as_str());
        assert_eq!(code.reason("m").code, code.as_str());
    }
    assert_eq!(ReasonCode::from_code("Stopped"), None);
    assert_eq!(ReasonCode::from_code(""), None);
}

#[test]
fn the_registry_matches_the_documented_table() {
    let table = T02
        .split("### 4.8 原因码注册表")
        .nth(1)
        .unwrap()
        .split("### 4.9")
        .next()
        .unwrap();
    let mut documented = Vec::new();
    for line in table.lines().filter(|l| l.starts_with("| `")) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let effect = cells[2].to_lowercase();
        for code in cells[1].split('、') {
            documented.push((code.trim().trim_matches('`').to_owned(), effect.clone()));
        }
    }
    let expected: Vec<_> = LOCKED
        .iter()
        .map(|(c, e)| ((*c).to_owned(), (*e).to_owned()))
        .collect();
    assert_eq!(documented, expected);
}

/// The policy crate and the core decision validator agree on which codes
/// force an unrated denial (ADR 0013).
#[test]
fn unrated_codes_agree_with_the_core_decision_contract() {
    for code in ReasonCode::ALL {
        // Decoding a decision runs the same wire validation.
        let decode = |effect: &str, risk: Option<&str>| {
            serde_json::from_value::<Decision>(json!({
                "call": "7979a783-3202-4c37-81e0-5504bb5f6049", "effect": effect, "risk": risk,
                "reasons": [{"code": code.as_str(), "message": "m"}],
                "approval": if effect == "ask" { json!("7979a783-3202-4c37-81e0-5504bb5f6050") } else { json!(null) },
                "constraints": null, "audit_seq": 1}))
        };
        assert_eq!(
            decode("deny", Some("l1_sandboxed")).is_err(),
            code.unrated(),
            "{code}"
        );
        assert!(decode("deny", None).is_ok(), "{code}");
        if !code.unrated() {
            assert!(decode("ask", Some("l1_sandboxed")).is_ok(), "{code}");
        }
    }
}
