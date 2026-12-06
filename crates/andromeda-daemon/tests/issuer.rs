//! The kernel's envelope issuer (T04 over T02 `envelope_spec`): a re-issue
//! (T03 §4.9.3) keeps the IDs of the grants it continues, keeps the
//! person's and the operator's grants as this kernel signed them (and
//! refuses one it did not sign), and ends no later than it is told.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use andromeda_core::{Grant, GrantSource, SessionId, SessionOrigin, SigningKey, sign};
use andromeda_daemon::kernel::{BootContext, KernelIssuer};
use andromeda_policy::{PathVars, RuleSet, RuleSource};
use andromeda_runtime::sessions::{EnvelopeIssuer, IssueError, IssueRequest, KernelContext};
use chrono::{DateTime, TimeDelta, Utc};

fn now() -> DateTime<Utc> {
    "2026-12-06T12:00:00Z".parse().unwrap()
}

fn rules() -> RuleSet {
    let dir = Path::new("../andromeda-policy/builtin");
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
    let texts: Vec<(String, String)> = [
        "10-egress.toml",
        "20-packages.toml",
        "30-exec.toml",
        "40-templates.toml",
        "50-confirm.toml",
    ]
    .iter()
    .map(|n| ((*n).to_owned(), read(&format!("defaults/{n}"))))
    .collect();
    let builtin = read("builtin.toml");
    let sources: Vec<RuleSource<'_>> = texts
        .iter()
        .map(|(name, text)| RuleSource { name, text })
        .collect();
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: &builtin,
        },
        &sources,
        &PathVars {
            andromeda_home: "/vol".into(),
            workspace: "/workspace".into(),
            lisa_home: "/vol/lisa".into(),
            aliases: vec![],
        },
    )
    .unwrap()
}

/// A grant signed by `key`, from a person's approval.
fn approved(key: &SigningKey, template: &Grant) -> Grant {
    let mut g = template.clone();
    g.id = andromeda_core::CapabilityId::new();
    g.source = GrantSource::Approval {
        approval: andromeda_core::ApprovalId::new(),
    };
    g.signature = sign(key, &g).unwrap();
    g
}

#[test]
fn a_reissue_continues_grants_and_keeps_what_this_kernel_signed() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let issuer = KernelIssuer::new(key.clone());
    let ctx = BootContext::new(
        Arc::new(rules()),
        andromeda_core::GenerationId::new(1).unwrap(),
        Arc::new(AtomicBool::new(false)),
        vec![("local".parse().unwrap(), vec!["small".into()])],
        now(),
    )
    .unwrap();
    let snap = ctx.snapshot();
    let session = SessionId::new();
    let origin = SessionOrigin::Interactive;
    let request = |replaces, carry: &[Grant], not_after, at| {
        issuer.issue(&IssueRequest {
            ctx: &snap,
            session,
            origin: &origin,
            requested_mode: None,
            parent: None,
            created_at: now(),
            not_after,
            carry_grants: carry,
            replaces,
            now: at,
        })
    };
    let first = request(None, &[], None, now()).unwrap().envelope;
    assert!(issuer.verify_envelope(&first));
    let mine = approved(&key, &first.grants[0]);
    let end = first.expires_at - TimeDelta::hours(1);
    let later = now() + TimeDelta::minutes(5);
    let again = request(Some(&first), std::slice::from_ref(&mine), Some(end), later)
        .unwrap()
        .envelope;
    assert!(issuer.verify_envelope(&again));
    assert_ne!(again.id, first.id);
    assert_eq!(again.expires_at, end);
    // Every template grant continues the old one for its resource.
    for g in &first.grants {
        let same = again
            .grants
            .iter()
            .find(|n| n.resource == g.resource && n.id == g.id);
        assert!(same.is_some(), "{} lost its id", g.id);
    }
    // The person's grant, exactly as signed.
    assert!(again.grants.contains(&mine));
    assert_eq!(again.grants.len(), first.grants.len() + 1);

    // T03-16: grants a person gave for the session, signed here, are
    // carried like any other of this kernel's.
    let resource = first.grants[0].resource.clone();
    let approval = andromeda_core::ApprovalId::new();
    let given = issuer
        .sign_grants(session, approval, std::slice::from_ref(&resource), later)
        .unwrap();
    assert_eq!(given.len(), 1);
    assert_eq!(given[0].resource, resource);
    assert_eq!(given[0].source, GrantSource::Approval { approval });
    assert_eq!(given[0].session, Some(session));
    assert_eq!(
        given[0].confirmation,
        andromeda_core::ConfirmationPolicy::Never
    );
    let with = request(Some(&again), &given, None, later).unwrap().envelope;
    assert!(issuer.verify_envelope(&with));
    assert!(with.grants.contains(&given[0]));

    // A grant another key signed is never carried into an envelope.
    let foreign = approved(&SigningKey::from_bytes(&[8; 32]), &first.grants[0]);
    assert!(matches!(
        request(Some(&first), &[foreign], None, later),
        Err(IssueError::Other(_))
    ));
}
