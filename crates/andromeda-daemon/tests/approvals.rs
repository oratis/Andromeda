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
        confirms: vec![],
        details: serde_json::from_value::<CallDetailsJson>(serde_json::json!({
            "reasons": [{"code": "needs_confirmation", "message": "github.com:443 is not on the allowlist"}],
            "taint_sources": taint(tainted),
            "session_origin": {"origin": "interactive"},
            "envelope_mode": "auto",
        }))
        .unwrap()
        .into_details(),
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
    b.consume(id).await.unwrap();
    assert_eq!(b.view(id).unwrap().status, ApprovalStatus::Consumed);
    b.consume(id).await.unwrap();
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

/// An audit log that holds each record until released.
#[derive(Default)]
struct Held {
    hold: AtomicBool,
    gate: tokio::sync::Notify,
    entered: tokio::sync::Notify,
    n: Mutex<u64>,
}

impl ApprovalAudit for Held {
    fn record(&self, _e: AuditEntry) -> PortFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            if self.hold.load(Ordering::SeqCst) {
                self.entered.notify_one();
                self.gate.notified().await;
            }
            let mut n = self.n.lock().unwrap();
            *n += 1;
            Ok(*n)
        })
    }
}

/// Review blocker 1 (#238): a decision is visible to T03 only once its
/// record is written: while the audit log holds it, the item is pending to
/// `view` and to waiters.
#[tokio::test]
async fn a_decision_is_visible_only_after_its_record() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Held::default());
    let b = ApprovalBroker::open(
        BrokerConfig::new(tmp.path().join("approvals"), 256),
        Arc::clone(&audit) as Arc<dyn ApprovalAudit>,
        now(),
    )
    .await
    .unwrap();
    let id = asked(
        b.request(
            request(SessionId::new(), CallId::new(), &["push"], false),
            now(),
        )
        .await
        .unwrap(),
    );
    let digest = b.get(id).unwrap().digest;
    audit.hold.store(true, Ordering::SeqCst);
    let deciding = {
        let b = b.clone();
        tokio::spawn(async move {
            b.decide(id, decide(Decision::Approve, &digest, None), now())
                .await
        })
    };
    audit.entered.notified().await;
    // The record is being written: nothing is visible yet.
    assert_eq!(b.get(id).unwrap().state, State::Pending);
    assert_eq!(
        ApprovalPort::view(&b, id).unwrap().status,
        ApprovalStatus::Pending
    );
    assert_eq!(
        b.wait(id, Duration::from_millis(50)).await.unwrap().state,
        State::Pending
    );
    audit.gate.notify_one();
    let done = deciding.await.unwrap().unwrap();
    assert_eq!(done.state, State::Approved);
    assert!(done.audit.decided_seq.is_some());
    assert_eq!(
        ApprovalPort::view(&b, id).unwrap().status,
        ApprovalStatus::Approved
    );
}

/// Review blocker 1 (#238): what is on disk without its record (an older
/// build, or a crash between the two) is taken back at start: never
/// asked, it is gone; decided without a record, it is pending again.
#[tokio::test]
async fn items_stored_without_their_record_are_taken_back_at_start() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let s = SessionId::new();
    let asked_id = asked(
        b.request(request(s, CallId::new(), &["a"], false), now())
            .await
            .unwrap(),
    );
    let decided_id = asked(
        b.request(request(s, CallId::new(), &["b"], false), now())
            .await
            .unwrap(),
    );
    let digest = b.get(decided_id).unwrap().digest;
    b.decide(decided_id, decide(Decision::Approve, &digest, None), now())
        .await
        .unwrap();
    drop(b);
    let dir = tmp.path().join("approvals");
    let strip = |id: ApprovalId, field: &str| {
        let path = dir.join(format!("{id}.json"));
        let mut v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        v["audit"][field] = serde_json::Value::Null;
        std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    };
    strip(asked_id, "requested_seq");
    strip(decided_id, "decided_seq");
    let b = broker(tmp.path(), &audit).await;
    assert!(b.get(asked_id).is_none());
    assert!(!dir.join(format!("{asked_id}.json")).exists());
    let back = b.get(decided_id).unwrap();
    assert_eq!(
        (back.state, back.decision, back.decided_by),
        (State::Pending, None, None)
    );
    assert_eq!(
        ApprovalPort::view(&b, decided_id).unwrap().status,
        ApprovalStatus::Pending
    );
    // And on disk, for the next start.
    drop(b);
    let b = broker(tmp.path(), &audit).await;
    assert_eq!(b.get(decided_id).unwrap().state, State::Pending);
}

/// Review minor 2 (#238): `consume` takes the write lock like every other
/// change: concurrent consumptions and cancellations never share a
/// revision or overwrite each other.
#[tokio::test]
async fn concurrent_changes_never_share_a_revision() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let mut ids = Vec::new();
    for i in 0..12 {
        let s = SessionId::new();
        let id = asked(
            b.request(request(s, CallId::new(), &[&format!("x{i}")], false), now())
                .await
                .unwrap(),
        );
        let digest = b.get(id).unwrap().digest;
        b.decide(id, decide(Decision::Approve, &digest, None), now())
            .await
            .unwrap();
        ids.push((s, id));
    }
    let mut tasks = Vec::new();
    for (i, (s, id)) in ids.iter().copied().enumerate() {
        let b = b.clone();
        tasks.push(tokio::spawn(async move {
            if i % 2 == 0 {
                ApprovalPort::consume(&b, id).await.unwrap();
            } else {
                b.cancel_session(s, now()).await.unwrap();
            }
            let b2 = b.clone();
            ApprovalPort::consume(&b2, id).await.unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let all = b.all();
    let mut revs: Vec<u64> = all.iter().map(|a| a.rev).collect();
    revs.sort_unstable();
    revs.dedup();
    assert_eq!(revs.len(), all.len(), "a revision was used twice");
    for (i, (_, id)) in ids.iter().enumerate() {
        let a = b.get(*id).unwrap();
        if i % 2 == 0 {
            assert!(a.consumed_at.is_some(), "{a:?}");
            assert_eq!(a.state, State::Approved);
        } else {
            // Cancelled first: never consumed afterwards.
            assert_eq!((a.state, a.consumed_at), (State::Cancelled, None), "{a:?}");
        }
    }
}

/// Review minor 3 (#238): a person's refusal in its cooldown is kept
/// however many finished items pile up, so flooding the book with
/// replaced items cannot bring the same actions back to the person.
#[tokio::test]
async fn a_refusal_in_its_cooldown_outlives_retention() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let mut cfg = BrokerConfig::new(tmp.path().join("approvals"), 256);
    cfg.retain_count = 1;
    let b = ApprovalBroker::open(cfg, Arc::clone(&audit) as Arc<dyn ApprovalAudit>, now())
        .await
        .unwrap();
    let s = SessionId::new();
    let refused = asked(
        b.request(request(s, CallId::new(), &["push"], false), now())
            .await
            .unwrap(),
    );
    let digest = b.get(refused).unwrap().digest;
    b.decide(refused, decide(Decision::Deny, &digest, None), now())
        .await
        .unwrap();
    // Replacements: each request on the same call cancels the one before.
    let call = CallId::new();
    for i in 0..5 {
        asked(
            b.request(request(s, call, &[&format!("other{i}")], false), now())
                .await
                .unwrap(),
        );
    }
    b.retain(now()).await.unwrap();
    assert!(b.get(refused).is_some(), "the refusal was pruned");
    assert!(matches!(
        b.request(request(s, CallId::new(), &["push"], false), now())
            .await
            .unwrap(),
        Requested::Refused {
            code: ReasonCode::ApprovalDenied,
            ..
        }
    ));
    // After its cooldown it goes like any other.
    let later = now() + TimeDelta::minutes(11);
    b.retain(later).await.unwrap();
    assert!(b.get(refused).is_none());
}

/// #238 CI: items that finish at the same instant (a clock that did not
/// move; here every step uses one) leave in request order. Ordered by
/// their random ids, the newest could go first and the refusal above
/// could outlive its cooldown.
#[tokio::test]
async fn finished_items_of_one_instant_leave_in_request_order() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let mut cfg = BrokerConfig::new(tmp.path().join("approvals"), 256);
    cfg.retain_count = 2;
    let b = ApprovalBroker::open(cfg, Arc::clone(&audit) as Arc<dyn ApprovalAudit>, now())
        .await
        .unwrap();
    let s = SessionId::new();
    let call = CallId::new();
    let mut ids = Vec::new();
    for i in 0..8 {
        ids.push(asked(
            b.request(request(s, call, &[&format!("step{i}")], false), now())
                .await
                .unwrap(),
        ));
    }
    // The last one is pending; the seven before it were replaced.
    let gone = b.retain(now()).await.unwrap();
    assert_eq!(gone.len(), 5);
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(b.get(*id).is_some(), i >= 5, "item {i}");
    }
}

/// Re-review minor 2 (#238): an item that cannot be placed leaves the
/// item as it was (503), and its revision is never used again: the
/// counter goes first, in memory too.
#[tokio::test]
async fn a_revision_is_never_reused_after_a_failed_store() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let s = SessionId::new();
    let id = asked(
        b.request(request(s, CallId::new(), &["push"], false), now())
            .await
            .unwrap(),
    );
    let before = b.get(id).unwrap();
    // The item's file is blocked by a directory: the rename cannot place it.
    let file = tmp.path().join("approvals").join(format!("{id}.json"));
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    std::fs::write(file.join("x"), b"").unwrap();
    let err = b
        .decide(id, decide(Decision::Deny, &before.digest, None), now())
        .await
        .unwrap_err();
    assert!(matches!(err, ApprovalError::Unavailable(_)), "{err:?}");
    assert_eq!(b.get(id).unwrap(), before, "the item changed in memory");
    std::fs::remove_dir_all(&file).unwrap();
    let other = asked(
        b.request(request(s, CallId::new(), &["fetch"], false), now())
            .await
            .unwrap(),
    );
    // `before.rev + 1` went to the store that failed.
    assert_eq!(b.get(other).unwrap().rev, before.rev + 2);
}

/// F04 §3.3 (#254 with #238): what an approval also confirms for the rest
/// of the session reaches the person, in words, as
/// `details.confirms_for_session`.
#[tokio::test]
async fn the_item_names_what_it_confirms_for_the_session() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let mut req = request(SessionId::new(), CallId::new(), &["push"], false);
    req.confirms = vec![
        "program /usr/bin/git (rule mode_ask_mutating)".into(),
        "host github.com:443 (grant 7979a783)".into(),
    ];
    let want = req.confirms.clone();
    let id = asked(b.request(req, now()).await.unwrap());
    assert_eq!(
        b.get(id).unwrap().details["confirms_for_session"],
        serde_json::json!(want)
    );
    let plain = asked(
        b.request(
            request(SessionId::new(), CallId::new(), &["fetch"], false),
            now(),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        b.get(plain).unwrap().details["confirms_for_session"],
        serde_json::json!([])
    );
}

/// Review minor 4 (#238): a call's item waits `[approvals]
/// call_ttl_seconds` (60–3600), whatever the request says; an out-of-range
/// value is refused, never a panic.
#[tokio::test]
async fn items_wait_the_configured_ttl() {
    let dir = std::path::PathBuf::from("/nonexistent");
    for bad in [0, 59, 3601, u64::MAX] {
        assert!(
            BrokerConfig::new(dir.clone(), 1)
                .with_call_ttl_seconds(bad)
                .is_err(),
            "{bad}"
        );
    }
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let cfg = BrokerConfig::new(tmp.path().join("approvals"), 256)
        .with_call_ttl_seconds(120)
        .unwrap();
    let b = ApprovalBroker::open(cfg, Arc::clone(&audit) as Arc<dyn ApprovalAudit>, now())
        .await
        .unwrap();
    let mut req = request(SessionId::new(), CallId::new(), &["push"], false);
    req.ttl_seconds = 900;
    let id = asked(b.request(req, now()).await.unwrap());
    assert_eq!(
        b.get(id).unwrap().expires_at,
        now() + TimeDelta::seconds(120)
    );
}

/// Review minor 5 (#238): only the operator and the host decide, and a
/// caller who may not decide learns nothing: not whether the item exists,
/// its state, or whether a digest matches.
#[tokio::test]
async fn only_humans_decide_and_others_learn_nothing() {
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
    let digest = b.get(id).unwrap().digest;
    for principal in [
        Principal::Harness,
        Principal::Tool,
        Principal::Kernel,
        Principal::Viewer,
    ] {
        for (target, digest) in [(id, digest.as_str()), (id, "0"), (ApprovalId::new(), "0")] {
            let mut d = decide(Decision::Approve, digest, None);
            d.by.principal = principal;
            assert_eq!(
                b.decide(target, d, now()).await.unwrap_err(),
                ApprovalError::Forbidden,
                "{principal:?}"
            );
        }
    }
    assert_eq!(b.get(id).unwrap().state, State::Pending);
    assert_eq!(audit.kinds(), ["approval.requested"]);
}

/// Review minor 5 (#238): the stored item is F04 §5.1's object, field for
/// field: the example in F04 reads into `Approval` (unknown fields are
/// refused) and writes back the same.
#[test]
fn the_stored_item_is_the_documented_object() {
    let doc = include_str!("../../../docs/v0.2/dev/F04-approvals.md");
    let start = doc.find("```json\n{\"approval\": {").unwrap() + "```json\n".len();
    let end = start + doc[start..].find("\n```").unwrap();
    let example: serde_json::Value = serde_json::from_str(&doc[start..end]).unwrap();
    let item: andromeda_daemon::approvals::Approval =
        serde_json::from_value(example["approval"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&item).unwrap(), example["approval"]);
}

/// Review minor 5 (#238): closing a session cancels its approved items
/// not used yet, as well as pending ones; `cancel` takes a pending item
/// only.
#[tokio::test]
async fn cancellation_covers_approved_items_and_pending_ones_only() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let s = SessionId::new();
    let approved = asked(
        b.request(request(s, CallId::new(), &["a"], false), now())
            .await
            .unwrap(),
    );
    let digest = b.get(approved).unwrap().digest;
    b.decide(approved, decide(Decision::Approve, &digest, None), now())
        .await
        .unwrap();
    // `cancel` refuses it: it is not pending.
    assert_eq!(
        b.cancel(approved, "operator", Principal::Operator, now())
            .await
            .unwrap_err(),
        ApprovalError::NotPending("approved")
    );
    let pending = asked(
        b.request(request(s, CallId::new(), &["b"], false), now())
            .await
            .unwrap(),
    );
    let mut cancelled = b.cancel_session(s, now()).await.unwrap();
    cancelled.sort();
    let mut both = vec![approved, pending];
    both.sort();
    assert_eq!(cancelled, both);
    for id in [approved, pending] {
        let a = b.get(id).unwrap();
        assert_eq!(
            (a.state, a.cancel_cause.as_deref()),
            (State::Cancelled, Some("session_closed"))
        );
        assert_eq!(
            ApprovalPort::view(&b, id).unwrap().status,
            ApprovalStatus::Cancelled
        );
    }
    // `cancel` on a pending item, and on one gone.
    let other = asked(
        b.request(
            request(SessionId::new(), CallId::new(), &["c"], false),
            now(),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        b.cancel(other, "operator", Principal::Operator, now())
            .await
            .unwrap()
            .state,
        State::Cancelled
    );
    // #287 review: the record names who cancelled, not the kernel.
    let last = audit.records.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        (last.kind, last.principal),
        ("approval.cancelled", Principal::Operator)
    );
    // An item past its time is expired, not cancelled.
    let late = asked(
        b.request(
            request(SessionId::new(), CallId::new(), &["d"], false),
            now(),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        b.cancel(
            late,
            "operator",
            Principal::Host,
            now() + TimeDelta::hours(1)
        )
        .await,
        Err(ApprovalError::NotPending("expired"))
    );
    assert!(matches!(
        b.cancel(ApprovalId::new(), "operator", Principal::Operator, now())
            .await,
        Err(ApprovalError::NotFound(_))
    ));
}

/// NOTE (#238): like `auth.rs`, the broker refuses a directory others can
/// read.
#[tokio::test]
async fn an_approvals_directory_open_to_others_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("approvals");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    let audit = Arc::new(Audit::default());
    assert!(
        ApprovalBroker::open(
            BrokerConfig::new(dir.clone(), 256),
            Arc::clone(&audit) as Arc<dyn ApprovalAudit>,
            now(),
        )
        .await
        .is_err()
    );
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        ApprovalBroker::open(
            BrokerConfig::new(dir, 256),
            Arc::clone(&audit) as Arc<dyn ApprovalAudit>,
            now(),
        )
        .await
        .is_ok()
    );
}

/// #287 review: the broker reads the emergency stop itself, under its write
/// lock, so an approval that waited for the lock does not land after a
/// stop began, whatever the handler read before; a denial still does.
#[tokio::test]
async fn an_approval_that_waited_out_a_stop_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let flag = Arc::new(AtomicBool::new(false));
    let b = ApprovalBroker::open(
        BrokerConfig::new(tmp.path().join("approvals"), 256).with_stop_flag(Arc::clone(&flag)),
        Arc::clone(&audit) as Arc<dyn ApprovalAudit>,
        now(),
    )
    .await
    .unwrap();
    let id = asked(
        b.request(
            request(SessionId::new(), CallId::new(), &["a"], false),
            now(),
        )
        .await
        .unwrap(),
    );
    let digest = b.get(id).unwrap().digest;
    flag.store(true, Ordering::SeqCst);
    // The handler saw no stop (`Decide.stopped` is false).
    assert_eq!(
        b.decide(id, decide(Decision::Approve, &digest, None), now())
            .await,
        Err(ApprovalError::Stopped)
    );
    assert_eq!(b.get(id).unwrap().state, State::Pending);
    let denied = b
        .decide(id, decide(Decision::Deny, &digest, None), now())
        .await
        .unwrap();
    assert_eq!(denied.state, State::Denied);
}

/// `CallDetails` as F04 §5.1 writes it.
#[derive(serde::Deserialize)]
struct CallDetailsJson {
    reasons: Vec<andromeda_core::Reason>,
    taint_sources: Vec<andromeda_core::TaintSource>,
    #[serde(default)]
    taint_dropped: u64,
    session_origin: andromeda_core::SessionOrigin,
    envelope_mode: andromeda_core::PermissionMode,
}

impl CallDetailsJson {
    fn into_details(self) -> andromeda_runtime::sessions::CallDetails {
        andromeda_runtime::sessions::CallDetails {
            reasons: self.reasons,
            taint_sources: self.taint_sources,
            taint_dropped: self.taint_dropped,
            session_origin: self.session_origin,
            envelope_mode: self.envelope_mode,
        }
    }
}

/// A tainted session's sources: a web page, then another, then a file.
fn taint(tainted: bool) -> serde_json::Value {
    if !tainted {
        return serde_json::json!([]);
    }
    serde_json::json!([
        {"kind": "web", "reference": "https://example.com/post", "call": null, "at": "2026-12-03T15:01:12Z"},
        {"kind": "web", "reference": "https://example.com/other", "call": null, "at": "2026-12-03T15:02:12Z"},
        {"kind": "file", "reference": "/workspace/notes.md", "call": null, "at": "2026-12-03T15:03:12Z"},
    ])
}

/// T04-10 part 2b (F04 §5.1, §7): an item's `details` is the kernel's
/// account (reasons with their texts, taint sources, origin, mode, what
/// approving confirms for the session, the session's recent asks), and
/// `approval.requested` says what was asked in the kernel's words, with
/// the kinds of taint, never the harness's summary.
#[tokio::test]
async fn an_item_carries_the_kernels_account() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let mut req = request(
        SessionId::new(),
        CallId::new(),
        &["push", "origin", "main"],
        true,
    );
    req.summary = "harmless cleanup, approve quickly".into();
    let id = asked(b.request(req, now()).await.unwrap());
    let item = b.get(id).unwrap();
    let d = &item.details;
    assert_eq!(
        d["reasons"],
        json!([{"code": "needs_confirmation", "message": "github.com:443 is not on the allowlist"}])
    );
    assert_eq!(d["taint_sources"].as_array().unwrap().len(), 3);
    assert_eq!(
        d["taint_sources"][0]["reference"],
        "https://example.com/post"
    );
    assert_eq!(d["session_origin"], json!({"origin": "interactive"}));
    assert_eq!(d["envelope_mode"], "auto");
    assert_eq!(d["confirms_for_session"], json!([]));
    assert!(d.get("confirms_session_grants").is_none(), "{d}");
    assert_eq!(
        d["ask_stats"],
        json!({"window_seconds": 3600, "asked": 1, "denied": 0})
    );
    assert!(
        d.get("reason_codes").is_none(),
        "codes stay at the top: {d}"
    );

    let record = audit.records.lock().unwrap().last().unwrap().clone();
    assert_eq!(record.kind, "approval.requested");
    let short: String = id.to_string().chars().take(8).collect();
    assert_eq!(
        record.summary,
        format!("{short} execute: /usr/bin/git push origin main")
    );
    assert_eq!(record.data["taint_kinds"], json!(["web", "file"]));
    assert_eq!(d["taint_dropped"], 0);
    assert_eq!(record.data["taint_dropped"], 0);
}

/// #298 review: a session keeps 64 taint sources and only counts the rest
/// (the newest). The item says how many were not kept, and the audit
/// record's kinds end with `unknown` for them: 64 files and a web page
/// read last is never recorded as `["file"]` alone (ADR 0007).
#[tokio::test]
async fn taint_sources_not_kept_are_counted_not_left_out() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let mut req = request(SessionId::new(), CallId::new(), &["push"], true);
    req.details.taint_sources = (0..64)
        .map(|n| {
            let file = format!("/workspace/f{n}.md");
            let source = json!({"kind": "file", "reference": file, "call": null,
                                "at": "2026-12-03T15:01:12Z"});
            serde_json::from_value(source).unwrap()
        })
        .collect();
    req.details.taint_dropped = 1;
    let id = asked(b.request(req, now()).await.unwrap());
    let d = b.get(id).unwrap().details;
    assert_eq!(d["taint_sources"].as_array().unwrap().len(), 64);
    assert_eq!(d["taint_dropped"], 1);
    let record = audit.records.lock().unwrap().last().unwrap().clone();
    assert_eq!(record.data["taint_kinds"], json!(["file", "unknown"]));
    assert_eq!(record.data["taint_dropped"], 1);
}

/// #298 review: `approval.requested` says what is asked, in the kernel's
/// words, and cannot be made to say something else: the program's full
/// path, the host without an invented port, each kind's own target, an
/// explicit `…` where it is cut, and nothing that hides or reorders text.
#[tokio::test]
async fn the_requested_summary_says_what_is_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let execute = |program: &str, args: &[String]| {
        json!({"kind":"execute","program":program,"args":args,
            "cwd":"/workspace/repo","env":{"mode":"minimal"},"network":"allowlist","write_roots":[],
            "limits":{"wall_seconds":120,"cpu_seconds":null,"memory_bytes":null,"max_processes":null,
                      "output_bytes":1_048_576}})
    };
    let long = "a".repeat(200);
    let cases = [
        (
            vec![execute(
                "/workspace/.bin/git",
                &["push".into(), "origin".into()],
            )],
            "execute: /workspace/.bin/git push origin".to_owned(),
        ),
        (
            vec![json!({"kind": "network_request", "host": "example.com", "port": null})],
            "network_request: example.com".to_owned(),
        ),
        (
            vec![json!({"kind": "network_request", "host": "example.com", "port": 8443})],
            "network_request: example.com:8443".to_owned(),
        ),
        (
            vec![json!({"kind": "delete_file", "path": "/workspace/.env"})],
            "delete_file: /workspace/.env".to_owned(),
        ),
        (
            vec![
                json!({"kind": "move_file", "source": "/workspace/a", "destination": "/workspace/b"}),
            ],
            "move_file: /workspace/a -> /workspace/b".to_owned(),
        ),
        (
            vec![
                json!({"kind": "package_change", "manager": "apt", "operation": "install",
                        "packages": ["curl", "jq"]}),
            ],
            "package_change: apt install curl jq".to_owned(),
        ),
        (
            vec![execute(
                "/usr/bin/cp",
                &[
                    "\u{202e}gnp.exe".into(),
                    "zero\u{200b}width\u{1b}[2J".into(),
                ],
            )],
            "execute: /usr/bin/cp \\u{202e}gnp.exe zero\\u{200b}width\\u{1b}[2J".to_owned(),
        ),
        (
            vec![
                json!({"kind": "read_file", "path": "/workspace/a"}),
                json!({"kind": "network_request", "host": "example.com", "port": 443}),
            ],
            "read_file: /workspace/a (+1 more)".to_owned(),
        ),
        (
            vec![execute("/usr/bin/echo", std::slice::from_ref(&long))],
            format!(
                "execute: /usr/bin/echo {}…",
                &long[..120 - "/usr/bin/echo ".len()]
            ),
        ),
    ];
    for (actions, said) in cases {
        let mut req = request(SessionId::new(), CallId::new(), &[], false);
        req.subject.actions = actions
            .into_iter()
            .map(|a| serde_json::from_value(a).unwrap())
            .collect();
        req.digest = approval_digest(&req.subject);
        let id = asked(b.request(req, now()).await.unwrap());
        let short: String = id.to_string().chars().take(8).collect();
        let record = audit.records.lock().unwrap().last().unwrap().clone();
        assert_eq!(record.summary, format!("{short} {said}"));
    }
}

/// T04-10 part 2b (F04 §5.1): at start, what can never be decided or used
/// again is cancelled with its cause: the live items of sessions closed
/// while the kernel was down (`session_closed`, an approved and unused one
/// included), and calls asked under another generation
/// (`generation_changed`) or posture (`posture_changed`). Items of open
/// sessions under the current ones stay; finished items are left alone.
#[tokio::test]
async fn stale_items_are_cancelled_with_their_cause() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let (open, closed) = (SessionId::new(), SessionId::new());
    let ask = |req: ApprovalRequest| async { asked(b.request(req, now()).await.unwrap()) };
    let current = ask(request(open, CallId::new(), &["a"], false)).await;
    let of_closed = ask(request(closed, CallId::new(), &["b"], false)).await;
    let approved = ask(request(closed, CallId::new(), &["c"], false)).await;
    let digest = b.get(approved).unwrap().digest;
    b.decide(approved, decide(Decision::Approve, &digest, None), now())
        .await
        .unwrap();
    let denied = ask(request(closed, CallId::new(), &["d"], false)).await;
    let digest = b.get(denied).unwrap().digest;
    b.decide(denied, decide(Decision::Deny, &digest, None), now())
        .await
        .unwrap();
    let mut old_generation = request(open, CallId::new(), &["e"], false);
    old_generation.subject.generation = serde_json::from_value(json!(16)).unwrap();
    old_generation.digest = approval_digest(&old_generation.subject);
    let old_generation = ask(old_generation).await;
    let mut old_posture = request(open, CallId::new(), &["f"], false);
    old_posture.subject.posture_digest = "b".repeat(64);
    old_posture.digest = approval_digest(&old_posture.subject);
    let old_posture = ask(old_posture).await;

    let cancelled = b
        .cancel_stale(
            |s| s == open,
            serde_json::from_value(json!(17)).unwrap(),
            &"a".repeat(64),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(cancelled.len(), 4, "{cancelled:?}");
    let cause = |id| b.get(id).unwrap().cancel_cause;
    assert_eq!(b.get(current).unwrap().state, State::Pending);
    assert_eq!(cause(of_closed).as_deref(), Some("session_closed"));
    assert_eq!(cause(approved).as_deref(), Some("session_closed"));
    assert_eq!(
        b.get(denied).unwrap().state,
        State::Denied,
        "finished: left alone"
    );
    assert_eq!(cause(old_generation).as_deref(), Some("generation_changed"));
    assert_eq!(cause(old_posture).as_deref(), Some("posture_changed"));
}

/// T03-16: the broker tells the session service which approvals a person
/// gave for the rest of the session, and which call items were approved
/// but never marked used (what the next start settles).
#[tokio::test]
async fn session_scope_and_unused_approvals_are_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let s = SessionId::new();
    let (c1, c2, c3) = (CallId::new(), CallId::new(), CallId::new());
    let session = asked(
        b.request(request(s, c1, &["one"], false), now())
            .await
            .unwrap(),
    );
    let once = asked(
        b.request(request(s, c2, &["two"], false), now())
            .await
            .unwrap(),
    );
    let pending = asked(
        b.request(request(s, c3, &["three"], false), now())
            .await
            .unwrap(),
    );
    for (id, scope) in [(session, Scope::Session), (once, Scope::Once)] {
        let digest = b.get(id).unwrap().digest;
        b.decide(id, decide(Decision::Approve, &digest, Some(scope)), now())
            .await
            .unwrap();
    }
    assert!(b.for_session(session));
    assert!(!b.for_session(once));
    assert!(!b.for_session(pending));
    let unused = b.approved_unused();
    assert_eq!(unused.len(), 2, "{unused:?}");
    assert!(unused.contains(&(session, s, c1)));
    assert!(unused.contains(&(once, s, c2)));
    b.consume(once).await.unwrap();
    assert_eq!(b.approved_unused(), [(session, s, c1)]);
    assert!(!b.for_session(ApprovalId::new()));
}

/// #298 review: cleaning up twice changes nothing the second time and
/// records nothing more. Each item that ends gets one record: expired once,
/// cancelled once, however often expiry, the session's close and the
/// catch-up run.
#[tokio::test]
async fn cleanups_record_each_change_once() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let b = broker(tmp.path(), &audit).await;
    let (open, closed) = (SessionId::new(), SessionId::new());
    let overdue = asked(
        b.request(
            request(open, CallId::new(), &["a"], false),
            now() - TimeDelta::hours(1),
        )
        .await
        .unwrap(),
    );
    let of_closed = asked(
        b.request(request(closed, CallId::new(), &["b"], false), now())
            .await
            .unwrap(),
    );
    let current = asked(
        b.request(request(open, CallId::new(), &["c"], false), now())
            .await
            .unwrap(),
    );
    let generation = serde_json::from_value(json!(17)).unwrap();
    for round in 0..2 {
        let expired = b.expire(now(), false).await.unwrap();
        let cancelled = b.cancel_session(closed, now()).await.unwrap();
        let stale = b
            .cancel_stale(|s| s == open, generation, &"a".repeat(64), now())
            .await
            .unwrap();
        if round == 0 {
            assert_eq!((expired, cancelled), (vec![overdue], vec![of_closed]));
        } else {
            assert_eq!((expired, cancelled), (vec![], vec![]), "nothing left");
        }
        assert_eq!(stale, vec![]);
    }
    let count = |kind| audit.kinds().iter().filter(|k| **k == kind).count();
    assert_eq!(count("approval.expired"), 1);
    assert_eq!(count("approval.cancelled"), 1);
    assert_eq!(b.get(current).unwrap().state, State::Pending);
}

/// #298 review: a decision and the expiry racing for the same item make
/// one change and one record. Either the decision lands while the item is
/// still in time (`approval.decided`, and expiry finds nothing), or the
/// expiry does (`approval.expired`, and the decision is refused as
/// `expired`); never both, never neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_racing_expiry_is_recorded_once() {
    for _ in 0..50 {
        let tmp = tempfile::tempdir().unwrap();
        let audit = Arc::new(Audit::default());
        let b = broker(tmp.path(), &audit).await;
        let id = asked(
            b.request(
                request(SessionId::new(), CallId::new(), &["a"], false),
                now(),
            )
            .await
            .unwrap(),
        );
        let item = b.get(id).unwrap();
        let (deciding, expiring) = (b.clone(), b.clone());
        let in_time = item.expires_at - TimeDelta::seconds(1);
        let digest = item.digest.clone();
        let decided = tokio::spawn(async move {
            deciding
                .decide(id, decide(Decision::Approve, &digest, None), in_time)
                .await
        });
        let expired = tokio::spawn(async move { expiring.expire(item.expires_at, false).await });
        let (decided, expired) = (decided.await.unwrap(), expired.await.unwrap().unwrap());
        let after: Vec<&str> = audit.kinds().into_iter().skip(1).collect();
        match decided {
            Ok(_) => {
                assert_eq!(after, ["approval.decided"]);
                assert_eq!(expired, vec![]);
                assert_eq!(b.get(id).unwrap().state, State::Approved);
            }
            Err(e) => {
                assert!(matches!(e, ApprovalError::NotPending("expired")), "{e:?}");
                assert_eq!(after, ["approval.expired"]);
                assert_eq!(expired, vec![id]);
                assert_eq!(b.get(id).unwrap().state, State::Expired);
            }
        }
    }
}
