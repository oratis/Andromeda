#![cfg(unix)]
//! T04-10 part 1: the approval broker (T04 §4.8, F04 §3.4, §5).

use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{ApprovalId, CallId, EnvelopeId, Principal, RiskLevel, SessionId};
use andromeda_daemon::approvals::{
    ApprovalAudit, ApprovalBroker, ApprovalError, AuditEntry, BrokerConfig, Decide, DecidedBy,
    Decision, Scope, State,
};
use andromeda_policy::{ApprovalStatus, ApprovalSubject, ReasonCode, approval_digest};
use andromeda_runtime::sessions::{ApprovalPort, ApprovalRequest, PortFuture, Requested};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::json;

fn now() -> DateTime<Utc> {
    "2026-12-03T15:00:00Z".parse().unwrap()
}

#[derive(Default)]
struct Audit {
    records: Mutex<Vec<AuditEntry>>,
    fail: AtomicBool,
}

impl Audit {
    fn kinds(&self) -> Vec<&'static str> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.kind)
            .collect()
    }
}

impl ApprovalAudit for Audit {
    fn record(&self, e: AuditEntry) -> PortFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            if self.fail.load(Ordering::SeqCst) {
                return Err("audit unwritable".into());
            }
            let mut r = self.records.lock().unwrap();
            r.push(e);
            Ok(r.len() as u64)
        })
    }
}

fn subject(session: SessionId, call: CallId, args: &[&str], tainted: bool) -> ApprovalSubject {
    ApprovalSubject {
        session,
        envelope: serde_json::from_value::<EnvelopeId>(json!("e2a9c3f0-1b2c-4d5e-8f60-718293a4b5c6")).unwrap(),
        call,
        tool: "bash".into(),
        actions: vec![serde_json::from_value(json!({"kind":"execute","program":"/usr/bin/git","args":args,
            "cwd":"/workspace/repo","env":{"mode":"minimal"},"network":"allowlist","write_roots":[],
            "limits":{"wall_seconds":120,"cpu_seconds":null,"memory_bytes":null,"max_processes":null,
                      "output_bytes":1_048_576}}))
        .unwrap()],
        input_digest: "5".repeat(64),
        generation: serde_json::from_value(json!(17)).unwrap(),
        posture_digest: "a".repeat(64),
        change_digest: None,
        offered_grants: vec![serde_json::from_value(json!({"type":"network",
            "host":{"match":"exact","host":"github.com"},"port":443}))
        .unwrap()],
        tainted,
        reason_codes: vec!["needs_confirmation".into()],
    }
}

fn request(session: SessionId, call: CallId, args: &[&str], tainted: bool) -> ApprovalRequest {
    let subject = subject(session, call, args, tainted);
    ApprovalRequest {
        session,
        call,
        summary: "git push origin main".into(),
        digest: approval_digest(&subject),
        subject,
        risk: Some(RiskLevel::L3ExternalSideEffect),
        tainted,
        ttl_seconds: 600,
    }
}

fn operator(surface: &str) -> DecidedBy {
    DecidedBy {
        principal: Principal::Operator,
        surface: surface.into(),
        uid: Some(1001),
        listener: Some("control".into()),
    }
}

fn decide(decision: Decision, digest: &str, scope: Option<Scope>) -> Decide {
    Decide {
        decision,
        digest: digest.into(),
        scope,
        note: None,
        by: operator("console"),
        stopped: false,
    }
}

async fn broker(dir: &std::path::Path, audit: &Arc<Audit>) -> ApprovalBroker {
    ApprovalBroker::open(
        BrokerConfig::new(dir.join("approvals"), 256),
        Arc::clone(audit) as Arc<dyn ApprovalAudit>,
        now(),
    )
    .await
    .unwrap()
}

fn asked(r: Requested) -> ApprovalId {
    match r {
        Requested::Asked(id) => id,
        other @ Requested::Refused { .. } => panic!("refused: {other:?}"),
    }
}

/// A request becomes a pending item on disk (0600 in a 0700 directory)
/// with its audit record; the same call and content asks once; changed
/// content replaces the earlier item.
#[tokio::test]
async fn requests_are_stored_merged_and_replaced() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let (s, c) = (SessionId::new(), CallId::new());
    let first = asked(
        b.request(request(s, c, &["push"], false), now())
            .await
            .unwrap(),
    );
    let item = b.get(first).unwrap();
    assert_eq!(item.state, State::Pending);
    assert_eq!(item.scopes, [Scope::Once, Scope::Session]);
    assert_eq!(item.expires_at, now() + TimeDelta::seconds(600));
    assert_eq!(item.audit.requested_seq, Some(1));
    let dir = tmp.path().join("approvals");
    assert_eq!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let file = dir.join(format!("{first}.json"));
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(b.view(first).unwrap().status, ApprovalStatus::Pending);
    // Same call, same content: the same item, no new record.
    let again = asked(
        b.request(request(s, c, &["push"], false), now())
            .await
            .unwrap(),
    );
    assert_eq!(again, first);
    assert_eq!(audit.kinds(), ["approval.requested"]);
    // Same call, other content: the earlier one is replaced.
    let second = asked(
        b.request(request(s, c, &["push", "-f"], false), now())
            .await
            .unwrap(),
    );
    assert_ne!(second, first);
    let old = b.get(first).unwrap();
    assert_eq!(
        (old.state, old.cancel_cause.as_deref()),
        (State::Cancelled, Some("replaced"))
    );
    assert_eq!(
        audit.kinds(),
        [
            "approval.requested",
            "approval.cancelled",
            "approval.requested"
        ]
    );
    // A tainted session is offered `once` only.
    let tainted = asked(
        b.request(request(s, CallId::new(), &["fetch"], true), now())
            .await
            .unwrap(),
    );
    assert_eq!(b.get(tainted).unwrap().scopes, [Scope::Once]);
}

/// F04 §4.2: the digest must match byte for byte; the scope must be
/// offered (and absent on a denial); the surface must fit the principal;
/// only a pending item is decided; approve is refused during a stop.
#[tokio::test]
async fn decisions_check_digest_scope_surface_and_state() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let s = SessionId::new();
    let id = asked(
        b.request(request(s, CallId::new(), &["push"], true), now())
            .await
            .unwrap(),
    );
    let digest = b.get(id).unwrap().digest;
    let err = |r: Result<_, ApprovalError>| r.unwrap_err();
    assert_eq!(
        err(b
            .decide(id, decide(Decision::Approve, &"0".repeat(64), None), now())
            .await),
        ApprovalError::DigestMismatch
    );
    assert!(matches!(
        err(b
            .decide(
                id,
                decide(Decision::Approve, &digest, Some(Scope::Session)),
                now()
            )
            .await),
        ApprovalError::BadRequest(_)
    ));
    assert!(matches!(
        err(b
            .decide(
                id,
                decide(Decision::Deny, &digest, Some(Scope::Once)),
                now()
            )
            .await),
        ApprovalError::BadRequest(_)
    ));
    let mut wrong = decide(Decision::Approve, &digest, None);
    wrong.by.surface = "macos".into();
    assert!(matches!(
        err(b.decide(id, wrong, now()).await),
        ApprovalError::BadRequest(_)
    ));
    let mut stopped = decide(Decision::Approve, &digest, None);
    stopped.stopped = true;
    assert_eq!(
        err(b.decide(id, stopped, now()).await),
        ApprovalError::Stopped
    );
    assert_eq!(b.get(id).unwrap().state, State::Pending);
    let done = b
        .decide(id, decide(Decision::Approve, &digest, None), now())
        .await
        .unwrap();
    assert_eq!(
        (done.state, done.scope),
        (State::Approved, Some(Scope::Once))
    );
    assert_eq!(done.decided_by.unwrap().surface, "console");
    assert!(done.audit.decided_seq.is_some());
    assert_eq!(
        err(b
            .decide(id, decide(Decision::Deny, &digest, None), now())
            .await),
        ApprovalError::NotPending("approved")
    );
    // Used once: consumed, and never `approved` again for T02.
    assert_eq!(b.view(id).unwrap().status, ApprovalStatus::Approved);
    b.consume(id).unwrap();
    assert_eq!(b.view(id).unwrap().status, ApprovalStatus::Consumed);
    b.consume(id).unwrap();
    assert_eq!(
        ApprovalError::DigestMismatch.wire().1,
        "approval_digest_mismatch"
    );
    assert_eq!(ApprovalError::NotPending("approved").wire().0, 409);
}

/// F04 §3.4 items 5 and 6: after a refusal the same actions in the same
/// session are refused without asking for 10 minutes; at most 16 pending
/// per session and `max_pending` in all.
#[tokio::test]
async fn refusals_cool_down_and_caps_hold() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let s = SessionId::new();
    let id = asked(
        b.request(request(s, CallId::new(), &["push"], false), now())
            .await
            .unwrap(),
    );
    let digest = b.get(id).unwrap().digest;
    b.decide(id, decide(Decision::Deny, &digest, None), now())
        .await
        .unwrap();
    // Another call with the same actions: refused, naming the item.
    match b
        .request(
            request(s, CallId::new(), &["push"], false),
            now() + TimeDelta::minutes(5),
        )
        .await
        .unwrap()
    {
        Requested::Refused { code, message } => {
            assert_eq!(code, ReasonCode::ApprovalDenied);
            assert!(message.contains(&id.to_string()));
        }
        other @ Requested::Asked(_) => panic!("{other:?}"),
    }
    // Other actions, another session, or after 10 minutes: asked.
    asked(
        b.request(request(s, CallId::new(), &["fetch"], false), now())
            .await
            .unwrap(),
    );
    asked(
        b.request(
            request(SessionId::new(), CallId::new(), &["push"], false),
            now(),
        )
        .await
        .unwrap(),
    );
    asked(
        b.request(
            request(s, CallId::new(), &["push"], false),
            now() + TimeDelta::minutes(11),
        )
        .await
        .unwrap(),
    );
    // 16 pending in one session.
    let full = SessionId::new();
    for i in 0..16 {
        asked(
            b.request(
                request(full, CallId::new(), &[&format!("x{i}")], false),
                now(),
            )
            .await
            .unwrap(),
        );
    }
    match b
        .request(request(full, CallId::new(), &["more"], false), now())
        .await
        .unwrap()
    {
        Requested::Refused { code, .. } => assert_eq!(code, ReasonCode::TooManyPending),
        other @ Requested::Asked(_) => panic!("{other:?}"),
    }
    // The global cap.
    let tmp2 = tempfile::tempdir().unwrap();
    let mut cfg = BrokerConfig::new(tmp2.path().join("approvals"), 2);
    cfg.per_session = 16;
    let small = ApprovalBroker::open(cfg, Arc::clone(&audit) as Arc<dyn ApprovalAudit>, now())
        .await
        .unwrap();
    for _ in 0..2 {
        asked(
            small
                .request(
                    request(SessionId::new(), CallId::new(), &["a"], false),
                    now(),
                )
                .await
                .unwrap(),
        );
    }
    assert!(matches!(
        small
            .request(
                request(SessionId::new(), CallId::new(), &["a"], false),
                now()
            )
            .await
            .unwrap(),
        Requested::Refused {
            code: ReasonCode::TooManyPending,
            ..
        }
    ));
}

/// F04 §3.5, §5.6: pending items expire (a refusal); a restart keeps the
/// items and the revision, and expires those that ran out meanwhile as
/// `late`; a session's close cancels its live items.
#[tokio::test]
async fn items_expire_survive_a_restart_and_close_with_their_session() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let s = SessionId::new();
    let early = asked(
        b.request(request(s, CallId::new(), &["a"], false), now())
            .await
            .unwrap(),
    );
    let later = asked(
        b.request(
            request(s, CallId::new(), &["b"], false),
            now() + TimeDelta::minutes(9),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        b.expire(now() + TimeDelta::minutes(10), false)
            .await
            .unwrap(),
        [early]
    );
    assert_eq!(b.view(early).unwrap().status, ApprovalStatus::Expired);
    let digest = b.get(early).unwrap().digest;
    assert_eq!(
        b.decide(
            early,
            decide(Decision::Approve, &digest, None),
            now() + TimeDelta::minutes(10)
        )
        .await
        .unwrap_err(),
        ApprovalError::NotPending("expired")
    );
    let rev = *b.rev().borrow();
    drop(b);
    // Down until after `later` ran out.
    let b = ApprovalBroker::open(
        BrokerConfig::new(tmp.path().join("approvals"), 256),
        Arc::clone(&audit) as Arc<dyn ApprovalAudit>,
        now() + TimeDelta::minutes(30),
    )
    .await
    .unwrap();
    assert!(*b.rev().borrow() > rev);
    assert_eq!(b.get(later).unwrap().state, State::Expired);
    let late = audit.records.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        (late.kind, late.data["late"].clone()),
        ("approval.expired", json!(true))
    );
    // A session's close.
    let other = SessionId::new();
    let live = asked(
        b.request(
            request(other, CallId::new(), &["c"], false),
            now() + TimeDelta::minutes(30),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        b.cancel_session(other, now() + TimeDelta::minutes(31))
            .await
            .unwrap(),
        [live]
    );
    assert_eq!(
        b.get(live).unwrap().cancel_cause.as_deref(),
        Some("session_closed")
    );
}

/// T04 §4.12: a change whose audit record cannot be written does not
/// happen: a decision leaves the item pending, a request leaves nothing.
#[tokio::test]
async fn unaudited_changes_do_not_happen() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let s = SessionId::new();
    let id = asked(
        b.request(request(s, CallId::new(), &["push"], false), now())
            .await
            .unwrap(),
    );
    let digest = b.get(id).unwrap().digest;
    audit.fail.store(true, Ordering::SeqCst);
    assert!(matches!(
        b.decide(id, decide(Decision::Approve, &digest, None), now())
            .await,
        Err(ApprovalError::Unavailable(_))
    ));
    assert_eq!(b.get(id).unwrap().state, State::Pending);
    let before = b.all().len();
    assert!(
        b.request(request(s, CallId::new(), &["other"], false), now())
            .await
            .is_err()
    );
    assert_eq!(b.all().len(), before);
    // Restarted: what is on disk agrees.
    audit.fail.store(false, Ordering::SeqCst);
    drop(b);
    let b = broker(tmp.path(), &audit).await;
    assert_eq!(b.get(id).unwrap().state, State::Pending);
    assert_eq!(b.all().len(), before);
}

/// `wait` returns as soon as the item is decided, or at its limit.
#[tokio::test]
async fn waiting_ends_with_the_decision() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let id = asked(
        b.request(
            request(SessionId::new(), CallId::new(), &["push"], false),
            now(),
        )
        .await
        .unwrap(),
    );
    let still = b.wait(id, Duration::from_millis(100)).await.unwrap();
    assert_eq!(still.state, State::Pending);
    let digest = still.digest;
    let decider = b.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        decider
            .decide(id, decide(Decision::Deny, &digest, None), now())
            .await
            .unwrap();
    });
    let at = std::time::Instant::now();
    let done = b.wait(id, Duration::from_secs(10)).await.unwrap();
    assert_eq!(done.state, State::Denied);
    assert!(at.elapsed() < Duration::from_secs(5));
}
