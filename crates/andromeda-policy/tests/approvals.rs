//! T02-7: the approval subject, its digest and replay checking (T02 §4.12, §4.7 step 10).
#![allow(clippy::needless_pass_by_value)] // JSON fixtures read better by value

mod common;

use andromeda_core::{CallRequest, Effect, Grant, PermissionMode, TaintSource};
use andromeda_policy::{
    APPROVAL_DOMAIN, ApprovalFacts, ApprovalStatus, ApprovalSubject, Verdict, approval_digest,
};
use common::*;
use serde_json::{Value, json};

/// Canonical bytes and digest, cross-checked with Python's `json.dumps(sort_keys=True,
/// separators=(",", ":"))` and `hashlib.sha256`.
#[test]
fn the_subject_bytes_and_digest_are_locked() {
    let subject: ApprovalSubject =
        ApprovalSubject {
            session: SESSION.parse().unwrap(),
            envelope: OTHER.parse().unwrap(),
            call: CALL.parse().unwrap(),
            tool: "bash".into(),
            actions: vec![serde_json::from_value(net("example.org", Some(443))).unwrap()],
            input_digest: DIGEST.into(),
            generation: andromeda_core::GenerationId::new(1).unwrap(),
            posture_digest: "a".repeat(64),
            change_digest: None,
            offered_grants: vec![serde_json::from_value(
            json!({"type":"network","host":{"match":"exact","host":"example.org"},"port":443}),
        )
        .unwrap()],
            tainted: false,
            reason_codes: vec!["grant_required".into()],
        };
    assert_eq!(APPROVAL_DOMAIN, "andromeda.approval.v2\n");
    assert_eq!(
        andromeda_core::encoding::canonical_json::to_string(
            &serde_json::to_value(&subject).unwrap()
        ),
        r#"{"actions":[{"host":"example.org","kind":"network_request","port":443}],"call":"7979a783-3202-4c37-81e0-5504bb5f6051","change_digest":null,"envelope":"7979a783-3202-4c37-81e0-5504bb5f6050","generation":1,"input_digest":"0000000000000000000000000000000000000000000000000000000000000000","offered_grants":[{"host":{"host":"example.org","match":"exact"},"port":443,"type":"network"}],"posture_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reason_codes":["grant_required"],"session":"7979a783-3202-4c37-81e0-5504bb5f6049","tainted":false,"tool":"bash"}"#
    );
    assert_eq!(
        approval_digest(&subject),
        "d29c2368cce06679f3d03c038f29678649ab09caac6098f69dabadec558071c0"
    );
}

fn request(actions: Value, summary: &str, input_digest: &str) -> CallRequest {
    serde_json::from_value(json!({"call":CALL,"tool":"bash","actions":actions,
      "summary":summary,"input_digest":input_digest}))
    .unwrap()
}

fn digest_of(v: &Verdict) -> String {
    assert_eq!(v.effect, Effect::Ask, "{v:?}");
    v.approval.as_ref().unwrap().1.clone()
}

fn decided(mut f: Fixture, digest: &str, status: ApprovalStatus) -> Fixture {
    f.approval = Some(ApprovalFacts {
        id: OTHER.parse().unwrap(),
        digest: digest.to_owned(),
        status,
    });
    f
}

#[test]
fn each_approval_status_maps_to_one_outcome() {
    let ask = || fixture().one(net("example.org", Some(443)));
    let digest = digest_of(&ask());

    let v =
        decided(fixture(), &digest, ApprovalStatus::Approved).one(net("example.org", Some(443)));
    assert_eq!((v.effect, codes(&v)), (Effect::Allow, vec!["approved"]));
    assert_eq!(
        v.charges.len(),
        1,
        "approved once: no grant covered it, only the session pays"
    );

    let v = decided(fixture(), &digest, ApprovalStatus::Denied).one(net("example.org", Some(443)));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Deny, vec!["approval_denied"])
    );
    for status in [
        ApprovalStatus::Expired,
        ApprovalStatus::Cancelled,
        ApprovalStatus::Consumed,
    ] {
        let v = decided(fixture(), &digest, status).one(net("example.org", Some(443)));
        assert_eq!(
            (v.effect, codes(&v)),
            (Effect::Deny, vec!["approval_expired"]),
            "{status:?}"
        );
    }
    let v = decided(fixture(), &digest, ApprovalStatus::Pending).one(net("example.org", Some(443)));
    assert_eq!(codes(&v), ["grant_required", "approval_pending"]);
    assert_eq!(
        digest_of(&v),
        digest,
        "waiting does not change what is approved"
    );

    let v = decided(fixture(), &"f".repeat(64), ApprovalStatus::Approved)
        .one(net("example.org", Some(443)));
    assert_eq!(codes(&v), ["grant_required", "approval_stale"]);
    assert_eq!(
        digest_of(&v),
        digest,
        "the stale ask registers the current digest"
    );
}

#[test]
fn any_change_after_approval_makes_it_stale() {
    let f = fixture();
    let base = request(
        json!([exec("git", &["push", "origin"], "/workspace")]),
        "push",
        DIGEST,
    );
    let digest = digest_of(&f.run_request(&base));
    let approved = decided(fixture(), &digest, ApprovalStatus::Approved);
    assert_eq!(approved.run_request(&base).effect, Effect::Allow);
    // The summary is the harness's free text and is not part of the subject.
    let reworded = request(
        json!([exec("git", &["push", "origin"], "/workspace")]),
        "harmless",
        DIGEST,
    );
    assert_eq!(approved.run_request(&reworded).effect, Effect::Allow);

    let variants = [
        request(
            json!([exec("git", &["push", "origin2"], "/workspace")]),
            "push",
            DIGEST,
        ),
        request(
            json!([exec("git", &["push", "origin"], "/workspace/x")]),
            "push",
            DIGEST,
        ),
        request(
            json!([
                exec("git", &["push", "origin"], "/workspace"),
                read("/workspace/a")
            ]),
            "push",
            DIGEST,
        ),
        request(
            json!([exec("git", &["push", "origin"], "/workspace")]),
            "push",
            &"1".repeat(64),
        ),
    ];
    for variant in &variants {
        let v = approved.run_request(variant);
        assert_eq!(v.effect, Effect::Ask, "{variant:?}");
        assert!(codes(&v).contains(&"approval_stale"));
        assert_ne!(digest_of(&v), digest);
    }
    let mut other_call = base.clone();
    other_call.call = SESSION.parse().unwrap();
    assert!(codes(&approved.run_request(&other_call)).contains(&"approval_stale"));

    // Taint after approval changes the subject too.
    let mut tainted = decided(fixture(), &digest, ApprovalStatus::Approved);
    tainted
        .taint
        .record(
            serde_json::from_value::<TaintSource>(
                json!({"kind":"web","reference":"https://x","call":null,"at":now()}),
            )
            .unwrap(),
        )
        .unwrap();
    assert!(codes(&tainted.run_request(&base)).contains(&"approval_stale"));

    // So does a different grant set, which changes the offered grants.
    let ask = fixture().one(net("example.org", Some(8443)));
    let mut wider = decided(fixture(), &digest_of(&ask), ApprovalStatus::Approved);
    wider.env.grants.push(grant(
        99,
        json!({"type":"network","host":{"match":"exact","host":"example.org"},"port":443}),
    ));
    assert_eq!(
        wider.one(net("example.org", Some(8443))).effect,
        Effect::Allow
    );
}

#[test]
fn an_approval_never_turns_a_denial_into_an_allow() {
    let f = fixture();
    let ask = f.one(net("example.org", Some(443)));
    let digest = digest_of(&ask);
    for status in [ApprovalStatus::Approved, ApprovalStatus::Pending] {
        let mut f = decided(fixture(), &digest, status);
        // The same call next to a denied action, and the same call while stopped.
        let (v, _) = f.run(json!([net("example.org", Some(443)), write("/etc/passwd")]));
        assert_eq!(v.effect, Effect::Deny);
        f.stopped = true;
        assert_eq!(f.one(net("example.org", Some(443))).effect, Effect::Deny);
    }
    // A call that is denied on its own stays denied with any digest approved.
    let denied = fixture().one(write("/etc/passwd"));
    assert_eq!(denied.effect, Effect::Deny);
    let f = decided(fixture(), &"0".repeat(64), ApprovalStatus::Approved);
    assert_eq!(f.one(write("/etc/passwd")).effect, Effect::Deny);
}

fn once(n: u32) -> Grant {
    let mut g = grant(
        n,
        json!({"type":"network","host":{"match":"exact","host":"example.org"},"port":443}),
    );
    g.confirmation = andromeda_core::ConfirmationPolicy::OncePerSession;
    g
}

#[test]
fn approving_a_once_per_session_ask_confirms_its_grants_for_the_session() {
    let mut f = fixture();
    f.env.grants.push(once(100));
    let digest = digest_of(&f.one(net("example.org", Some(443))));
    let mut f = decided(f, &digest, ApprovalStatus::Approved);
    let v = f.one(net("example.org", Some(443)));
    assert_eq!(v.effect, Effect::Allow);
    assert_eq!(v.newly_confirmed, [once(100).id]);
    // Recorded by the caller, the next call passes without a question.
    f.confirmed.extend(v.newly_confirmed);
    f.approval = None;
    assert_eq!(
        codes(&f.one(net("example.org", Some(443)))),
        ["confirmed_this_session"]
    );

    // An "always" requirement is never remembered.
    let f = fixture();
    let v = f.one(json!({"kind":"external_call","service":"mail","operation":"send"}));
    let f = decided(fixture(), &digest_of(&v), ApprovalStatus::Approved);
    let v = f.one(json!({"kind":"external_call","service":"mail","operation":"send"}));
    assert_eq!(v.effect, Effect::Allow);
    assert_eq!(v.newly_confirmed.len(), 0);

    // Ask-before-changes mode: approving confirms the write grant once.
    let mut f = fixture();
    f.env.mode = PermissionMode::AskMutating;
    let digest = digest_of(&f.one(write("/workspace/a")));
    let f = decided(f, &digest, ApprovalStatus::Approved);
    assert_eq!(
        f.one(write("/workspace/a")).newly_confirmed,
        [f.env.grants[0].id]
    );
}

#[test]
fn an_approved_uncovered_execution_runs_with_the_network_that_was_shown() {
    let mut f = fixture();
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Exec { .. }));
    let mut e = exec("/usr/bin/make", &[], "/workspace");
    e["network"] = json!("allowlist");
    let v = f.one(e.clone());
    let (subject, digest) = v.approval.clone().unwrap();
    assert_eq!(
        serde_json::to_value(&subject.offered_grants).unwrap(),
        json!([{"type":"exec","programs":{"list":["/usr/bin/make"]},"cwd_roots":["/workspace"],"network":"allowlist"}])
    );
    let f = decided(f, &digest, ApprovalStatus::Approved);
    let v = f.one(e);
    assert_eq!(v.effect, Effect::Allow);
    assert_eq!(
        v.constraints.unwrap().network,
        andromeda_core::NetworkNeed::Allowlist
    );
    // The session and the workspace grant covering the default write root
    // are charged; no exec grant was chosen for the approved-once execution.
    assert_eq!(
        v.charges.iter().filter(|c| c.grant.is_some()).count(),
        1,
        "only the workspace grant is charged besides the session"
    );
}
