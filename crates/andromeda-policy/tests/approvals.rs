//! T02-7: the approval subject, its digest and replay checking (T02 §4.12, §4.7 step 10).
#![allow(clippy::needless_pass_by_value)] // JSON fixtures read better by value

mod common;

use andromeda_core::{CallRequest, Effect, Grant, PermissionMode, TaintSource};
use andromeda_policy::{
    APPROVAL_DOMAIN, ApprovalFacts, ApprovalStatus, ApprovalSubject, Verdict, approval_digest,
};
use common::*;
use serde_json::{Value, json};

/// The shared fixture with `example.org` on LISA's list
/// ([`LISA_REACHES_EXAMPLE`]): the network requests here stand for calls
/// that ask (release item 56).
fn fixture() -> Fixture {
    common::fixture().lisa_reaches_example()
}

/// Canonical bytes and digest, cross-checked with Python's `json.dumps(sort_keys=True,
/// separators=(",", ":"), ensure_ascii=False)` encoded as UTF-8 and `hashlib.sha256`.
/// (`ensure_ascii` must be off: `serde_json` writes non-ASCII text as raw UTF-8.)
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
}

#[test]
fn an_unrelated_grant_does_not_affect_the_approval() {
    // A grant for port 443 does not cover the call on 8443, so the offered
    // grants and the digest stay the same.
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
fn a_changed_set_of_offered_grants_makes_the_approval_stale() {
    let mv = json!({"kind":"move_file","source":"/opt/a","destination":"/opt/b"});
    let ask = fixture().one(mv.clone());
    let digest = digest_of(&ask);
    let offered = ask.approval.as_ref().unwrap().0.offered_grants.len();
    // The destination is now covered: one grant fewer is offered.
    let mut covered = decided(fixture(), &digest, ApprovalStatus::Approved);
    covered.env.grants.push(grant(
        98,
        json!({"type":"files","root":"/opt/b","access":"read_write"}),
    ));
    let v = covered.one(mv);
    assert_eq!(v.effect, Effect::Ask, "{v:?}");
    assert!(codes(&v).contains(&"approval_stale"), "{v:?}");
    assert_eq!(v.approval.unwrap().0.offered_grants.len(), offered - 1);
}

/// A session-level change re-issues the envelope (T03 §4.9.3): a new
/// envelope id, generation or posture digest all invalidate the approval.
#[test]
fn a_reissued_envelope_makes_the_approval_stale() {
    let digest = digest_of(&fixture().one(net("example.org", Some(443))));
    let mut new_id = decided(fixture(), &digest, ApprovalStatus::Approved);
    new_id.env.id = SESSION.parse().unwrap();
    let mut new_generation = decided(fixture(), &digest, ApprovalStatus::Approved);
    new_generation.env.generation = andromeda_core::GenerationId::new(2).unwrap();
    new_generation.generation = 2;
    let new_posture = decided(fixture(), &digest, ApprovalStatus::Approved)
        .with_posture(posture_json("disposable", "enforced", &["/srv/data"]));
    for f in [new_id, new_generation, new_posture] {
        let v = f.one(net("example.org", Some(443)));
        assert_eq!(v.effect, Effect::Ask, "{v:?}");
        assert!(codes(&v).contains(&"approval_stale"), "{v:?}");
    }
}

/// A Ring 2 change with executable content: always asks (T02 §4.10 row 7).
fn change_action(digest: &str) -> Value {
    json!({"kind":"harness_change","change":SESSION,"content_digest":digest,
      "classification":{"ring":"ring2","direction":"neutral","kinds":["tool"],"executable":true,
      "adds_egress":[],"adds_secret_refs":[],"packages":[]}})
}

fn with_change(mut f: Fixture, digest: &str) -> Fixture {
    f.env.grants.push(grant(
        210,
        json!({"type":"harness","max_ring":"ring2","kinds":["tool"],"allow_executable":true}),
    ));
    f.change = Some(stored_change(
        SESSION.parse().unwrap(),
        digest,
        andromeda_core::GenerationId::new(1).unwrap(),
        serde_json::from_value(change_action(digest)["classification"].clone()).unwrap(),
    ));
    f
}

/// T02 §6: the change content is replaced after the approval. The subject
/// carries the stored content digest, so the approval no longer matches.
#[test]
fn replacing_a_change_after_approval_makes_it_stale() {
    let first = "1".repeat(64);
    let ask = with_change(fixture(), &first).one(change_action(&first));
    let (subject, digest) = ask.approval.clone().unwrap_or_else(|| panic!("{ask:?}"));
    assert_eq!(subject.change_digest.as_deref(), Some(first.as_str()));
    let approved = with_change(
        decided(fixture(), &digest, ApprovalStatus::Approved),
        &first,
    );
    assert_eq!(approved.one(change_action(&first)).effect, Effect::Allow);
    let second = "2".repeat(64);
    let replaced = with_change(
        decided(fixture(), &digest, ApprovalStatus::Approved),
        &second,
    );
    let v = replaced.one(change_action(&second));
    assert_eq!(v.effect, Effect::Ask, "{v:?}");
    assert!(codes(&v).contains(&"approval_stale"));
    // Claiming the old digest for the new content is refused outright.
    let v = replaced.one(change_action(&first));
    assert_eq!(v.effect, Effect::Deny);
    assert!(codes(&v).contains(&"classification_mismatch"), "{v:?}");
}

/// T02 §6: a harness reports a stored Ring 1 change as Ring 2 with the real
/// content digest. The classification is T08's, never the request's, so
/// the call is refused rather than turned into a narrow Ring 2 question.
#[test]
fn a_self_reported_ring_is_never_trusted() {
    let digest = "1".repeat(64);
    let mut f = fixture();
    // A narrow grant that would cover the claimed Ring 2 memory change.
    f.env.grants.push(grant(
        210,
        json!({"type":"harness","max_ring":"ring2","kinds":["memory"],"allow_executable":false}),
    ));
    f.change = Some(stored_change(
        SESSION.parse().unwrap(),
        &digest,
        andromeda_core::GenerationId::new(1).unwrap(),
        serde_json::from_value(
            json!({"ring":"ring1","direction":"loosen","kinds":["policy_rule"],
          "executable":false,"adds_egress":[],"adds_secret_refs":[],"packages":[]}),
        )
        .unwrap(),
    ));
    let claimed = json!({"kind":"harness_change","change":SESSION,"content_digest":digest,
      "classification":{"ring":"ring2","direction":"neutral","kinds":["memory"],"executable":false,
      "adds_egress":[],"adds_secret_refs":[],"packages":[]}});
    let v = f.one(claimed.clone());
    assert_eq!(
        (v.effect, v.approval.is_none()),
        (Effect::Deny, true),
        "{v:?}"
    );
    assert!(codes(&v).contains(&"classification_mismatch"), "{v:?}");
    // Not another change's id either, nor a change from another generation.
    let mut other = claimed.clone();
    other["change"] = json!(OTHER);
    let mut stored_ring2 = with_change(fixture(), &digest);
    stored_ring2.change = Some(stored_change(
        SESSION.parse().unwrap(),
        &digest,
        andromeda_core::GenerationId::new(1).unwrap(),
        serde_json::from_value(claimed["classification"].clone()).unwrap(),
    ));
    stored_ring2.env.grants.push(grant(
        211,
        json!({"type":"harness","max_ring":"ring2","kinds":["memory"],"allow_executable":false}),
    ));
    let v = stored_ring2.one(other);
    assert!(codes(&v).contains(&"classification_mismatch"), "{v:?}");
    stored_ring2.change = Some(stored_change(
        SESSION.parse().unwrap(),
        &digest,
        andromeda_core::GenerationId::new(2).unwrap(),
        serde_json::from_value(claimed["classification"].clone()).unwrap(),
    ));
    let v = stored_ring2.one(claimed);
    assert_eq!(v.effect, Effect::Deny, "{v:?}");
    assert!(codes(&v).contains(&"generation_conflict"), "{v:?}");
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
    // The matching digest is approved, then something outside the digest
    // denies the call: the approval cannot turn that into an allow.
    let mut exhausted = decided(fixture(), &digest, ApprovalStatus::Approved);
    exhausted.session_usage.uses = 100;
    let v = exhausted.one(net("example.org", Some(443)));
    assert_eq!(v.effect, Effect::Deny, "{v:?}");
    assert!(codes(&v).contains(&"budget_exhausted"), "{v:?}");
    let push = exec("git", &["push", "origin"], "/workspace");
    let push_digest = digest_of(&fixture().one(push.clone()));
    let mut ruled = decided(fixture(), &push_digest, ApprovalStatus::Approved);
    ruled.rules = rules_with(
        "schema = 1\nexec_rule = [{ id = \"no_push\", effect = \"deny\", programs = [\"git\"], args_prefix = [\"push\"], reason = \"x\" }]\n",
    );
    assert_eq!(ruled.one(push).effect, Effect::Deny);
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
    assert_eq!(
        v.newly_confirmed,
        [grant_key(
            once(100).id,
            "network_request",
            "example.org:443"
        )]
    );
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
        [rule_key("mode_ask_mutating", "write_file", "/workspace/a")]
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

/// An approved execution is still held to the posture's network ceiling:
/// on a personal machine `full` becomes `allowlist`.
#[test]
fn an_approved_execution_stays_under_the_posture_cap() {
    let mut f = fixture().with_posture(posture_json("personal", "enforced", &[]));
    // A sandbox that hides personal data meets L2 on a personal machine.
    f.executor = serde_json::from_value(
        json!({"level":"sandbox","features":[{"feature":"personal_data_hidden"}],
      "boundary":"container","backend":"linux-landlock"}),
    )
    .unwrap();
    f.env
        .grants
        .retain(|g| !matches!(g.resource, andromeda_core::Resource::Exec { .. }));
    let mut e = exec("/usr/bin/make", &[], "/workspace");
    e["network"] = json!("full");
    let digest = digest_of(&f.one(e.clone()));
    let f = decided(f, &digest, ApprovalStatus::Approved);
    let v = f.one(e);
    assert_eq!(v.effect, Effect::Allow, "{v:?}");
    assert_eq!(
        v.constraints.unwrap().network,
        andromeda_core::NetworkNeed::Allowlist
    );
}

fn unicode_subject() -> ApprovalSubject {
    ApprovalSubject {
        session: SESSION.parse().unwrap(),
        envelope: OTHER.parse().unwrap(),
        call: CALL.parse().unwrap(),
        tool: "bash".into(),
        actions: vec![
            serde_json::from_value(json!({"kind":"execute","program":"/usr/bin/git",
              "args":["commit","-m","修复\u{7}\n\"引号\""],"cwd":"/workspace",
              "env":{"mode":"explicit","vars":{"LANG":"zh_CN.UTF-8"}},"network":"none",
              "write_roots":["/workspace"],"limits":{"wall_seconds":60,"cpu_seconds":30,
              "memory_bytes":1_048_576,"max_processes":16,"output_bytes":1024}}))
            .unwrap(),
        ],
        input_digest: DIGEST.into(),
        generation: andromeda_core::GenerationId::new(3).unwrap(),
        posture_digest: "b".repeat(64),
        change_digest: Some("c".repeat(64)),
        offered_grants: vec![],
        tainted: true,
        reason_codes: vec!["grant_required".into(), "tainted_session".into()],
    }
}

/// Non-ASCII text, a control character, an explicit environment, limits,
/// a change digest and taint, cross-checked with Python's `json.dumps(…,
/// sort_keys=True, separators=(",", ":"), ensure_ascii=False)` encoded as
/// UTF-8. With the default `ensure_ascii=True` the digest differs.
#[test]
fn a_non_ascii_subject_is_locked_too() {
    let subject = unicode_subject();
    assert_eq!(
        andromeda_core::encoding::canonical_json::to_string(
            &serde_json::to_value(&subject).unwrap()
        ),
        r#"{"actions":[{"args":["commit","-m","修复\u0007\n\"引号\""],"cwd":"/workspace","env":{"mode":"explicit","vars":{"LANG":"zh_CN.UTF-8"}},"kind":"execute","limits":{"cpu_seconds":30,"max_processes":16,"memory_bytes":1048576,"output_bytes":1024,"wall_seconds":60},"network":"none","program":"/usr/bin/git","write_roots":["/workspace"]}],"call":"7979a783-3202-4c37-81e0-5504bb5f6051","change_digest":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","envelope":"7979a783-3202-4c37-81e0-5504bb5f6050","generation":3,"input_digest":"0000000000000000000000000000000000000000000000000000000000000000","offered_grants":[],"posture_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","reason_codes":["grant_required","tainted_session"],"session":"7979a783-3202-4c37-81e0-5504bb5f6049","tainted":true,"tool":"bash"}"#
    );
    assert_eq!(
        approval_digest(&subject),
        "9fa9e0441c465fc330f91d1fdf3920b7916a03e159c05d715b18c7f7bf93faaf"
    );
}
