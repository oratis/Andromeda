#![cfg(unix)]
//! T04-10 part 2: `/v2/approvals` (F04 §4.2, §5.4, §5.5) over the broker.

use std::collections::BTreeSet;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{CallId, EnvelopeId, Principal, RiskLevel, SessionId};
use andromeda_daemon::approvals::{ApprovalAudit, ApprovalBroker, AuditEntry, BrokerConfig};
use andromeda_daemon::approvals_api::{self, ApprovalsState};
use andromeda_daemon::listen::Caller;
use andromeda_daemon::peer::ListenerKind;
use andromeda_policy::{ApprovalSubject, approval_digest};
use andromeda_runtime::sessions::{ApprovalRequest, PortFuture, Requested};
use axum::Router;
use axum::routing::{get, post};
use chrono::Utc;
use serde_json::{Value, json};

mod support;

#[derive(Default)]
struct Audit {
    records: Mutex<Vec<AuditEntry>>,
}

impl ApprovalAudit for Audit {
    fn record(&self, e: AuditEntry) -> PortFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            let mut r = self.records.lock().unwrap();
            r.push(e);
            Ok(r.len() as u64)
        })
    }
}

fn request(session: SessionId, args: &[&str]) -> ApprovalRequest {
    let call = CallId::new();
    let subject = ApprovalSubject {
        session,
        envelope: serde_json::from_value::<EnvelopeId>(json!("e2a9c3f0-1b2c-4d5e-8f60-718293a4b5c6"))
            .unwrap(),
        call,
        tool: "bash".into(),
        actions: vec![
            serde_json::from_value(json!({"kind":"execute","program":"/usr/bin/git","args":args,
            "cwd":"/workspace/repo","env":{"mode":"minimal"},"network":"allowlist","write_roots":[],
            "limits":{"wall_seconds":120,"cpu_seconds":null,"memory_bytes":null,"max_processes":null,
                      "output_bytes":1_048_576}}))
            .unwrap(),
        ],
        input_digest: "5".repeat(64),
        generation: serde_json::from_value(json!(17)).unwrap(),
        posture_digest: "a".repeat(64),
        change_digest: None,
        offered_grants: vec![],
        tainted: false,
        reason_codes: vec!["needs_confirmation".into()],
    };
    ApprovalRequest {
        session,
        call,
        summary: format!("git {}", args.join(" ")),
        digest: approval_digest(&subject),
        subject,
        risk: Some(RiskLevel::L3ExternalSideEffect),
        tainted: false,
        ttl_seconds: 600,
        confirms: vec![],
        details: serde_json::from_value::<CallDetailsJson>(serde_json::json!({
            "reasons": [{"code": "needs_confirmation", "message": "github.com:443 is not on the allowlist"}],
            "taint_sources": [],
            "session_origin": {"origin": "interactive"},
            "envelope_mode": "auto",
        }))
        .unwrap()
        .into_details(),
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    broker: ApprovalBroker,
    /// The harness created this one; `theirs` it did not.
    mine: SessionId,
    theirs: SessionId,
    stopped: Arc<AtomicBool>,
    origin: approvals_api::OriginCheck,
    /// The helper's cgroup base, as step 7's link would report it now.
    cgroup_base: Arc<Mutex<Option<String>>>,
    /// How often ownership was asked.
    owns_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let broker = ApprovalBroker::open(
            BrokerConfig::new(dir.path().join("approvals"), 256),
            Arc::new(Audit::default()) as Arc<dyn ApprovalAudit>,
            Utc::now(),
        )
        .await
        .unwrap();
        Self {
            _dir: dir,
            broker,
            mine: SessionId::new(),
            theirs: SessionId::new(),
            stopped: Arc::new(AtomicBool::new(false)),
            origin: |_, _, _| None,
            cgroup_base: Arc::default(),
            owns_calls: Arc::default(),
        }
    }

    /// A new pending item; its id and digest.
    async fn ask(&self, session: SessionId, args: &[&str]) -> (String, String) {
        let req = request(session, args);
        let digest = req.digest.clone();
        match self.broker.request(req, Utc::now()).await.unwrap() {
            Requested::Asked(id) => (id.to_string(), digest),
            other @ Requested::Refused { .. } => panic!("{other:?}"),
        }
    }

    fn state(&self) -> ApprovalsState {
        let mine = self.mine;
        let calls = Arc::clone(&self.owns_calls);
        ApprovalsState {
            broker: self.broker.clone(),
            owns: Arc::new(move |id| -> PortFuture<'static, bool> {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(std::future::ready(id == mine))
            }),
            stopped: Arc::clone(&self.stopped),
            agents: vec![951, 1000],
            cgroup_base: {
                let base = Arc::clone(&self.cgroup_base);
                Arc::new(move || base.lock().unwrap().clone())
            },
            origin: self.origin,
        }
    }

    fn router(&self, caller: Caller) -> Router {
        Router::new()
            .route("/v2/approvals", get(approvals_api::list))
            .route("/v2/approvals/{id}", get(approvals_api::get))
            .route("/v2/approvals/{id}/decide", post(approvals_api::decide))
            .route("/v2/approvals/{id}/cancel", post(approvals_api::cancel))
            .with_state(self.state())
            .layer(axum::Extension(caller))
    }

    async fn call_as(&self, caller: Caller, method: &str, path: &str, body: &str) -> (u16, Value) {
        send(self.router(caller), method, path, body).await
    }

    async fn call(&self, who: Principal, method: &str, path: &str, body: &str) -> (u16, Value) {
        self.call_as(caller(who, ListenerKind::Control), method, path, body)
            .await
    }
}

async fn send(router: Router, method: &str, path: &str, body: &str) -> (u16, Value) {
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    {
        let request = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .body(axum::body::Body::from(body.to_owned()))
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

fn caller(principal: Principal, listener: ListenerKind) -> Caller {
    Caller {
        principal,
        uid: Some(1001),
        listener,
        pid: Some(4242),
        pid_start: None,
    }
}

fn ids(body: &Value) -> Vec<String> {
    body["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap().to_owned())
        .collect()
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

fn approve(digest: &str) -> String {
    json!({"decision":"approve","digest":digest,"surface":"cli"}).to_string()
}

/// F04 §5.4: operator and host see everything, the harness the items of
/// its own sessions only, the viewer only the outline; the tool nothing.
/// Lists leave out the subject, details, challenge and note and add the
/// action kinds; an item the caller may not see does not exist for it.
#[tokio::test]
async fn each_principal_sees_its_share() {
    let f = Fixture::new().await;
    let (a, digest) = f.ask(f.mine, &["push"]).await;
    let (b, _) = f.ask(f.theirs, &["fetch"]).await;
    // Decided, so decided_by shows.
    let (status, decided) = f
        .call(
            Principal::Operator,
            "POST",
            &format!("/v2/approvals/{a}/decide"),
            &approve(&digest),
        )
        .await;
    assert_eq!(status, 200, "{decided}");
    assert_eq!(decided["approval"]["decided_by"]["uid"], 1001);
    assert_eq!(decided["approval"]["decided_by"]["listener"], "control");

    for who in [Principal::Operator, Principal::Host] {
        let (status, list) = f.call(who, "GET", "/v2/approvals?state=all", "").await;
        assert_eq!(status, 200, "{list}");
        assert_eq!(ids(&list).len(), 2, "{who:?}");
        let item = &list["approvals"][1];
        for gone in ["subject", "details", "challenge", "note"] {
            assert!(item.get(gone).is_none(), "{gone}: {item}");
        }
        assert_eq!(item["action_kinds"], json!(["execute"]));
        let (_, detail) = f.call(who, "GET", &format!("/v2/approvals/{a}"), "").await;
        assert!(detail["approval"]["subject"].is_object(), "{detail}");
        assert_eq!(detail["approval"]["decided_by"]["uid"], 1001);
    }
    // The operator's list never names the decider's uid.
    let (_, list) = f
        .call(
            Principal::Operator,
            "GET",
            "/v2/approvals?state=approved",
            "",
        )
        .await;
    assert!(
        list["approvals"][0]["decided_by"].get("uid").is_none(),
        "{list}"
    );

    let (status, list) = f
        .call(Principal::Harness, "GET", "/v2/approvals?state=all", "")
        .await;
    assert_eq!(status, 200);
    assert_eq!(ids(&list), std::slice::from_ref(&a));
    let (status, detail) = f
        .call(Principal::Harness, "GET", &format!("/v2/approvals/{a}"), "")
        .await;
    assert_eq!(status, 200);
    let by = &detail["approval"]["decided_by"];
    assert!(
        by.get("uid").is_none() && by.get("listener").is_none(),
        "{by}"
    );
    assert!(detail["approval"]["subject"].is_object());
    let (status, _) = f
        .call(Principal::Harness, "GET", &format!("/v2/approvals/{b}"), "")
        .await;
    assert_eq!(status, 404);
    let (status, _) = f
        .call(
            Principal::Harness,
            "GET",
            &format!("/v2/approvals?session={}", f.theirs),
            "",
        )
        .await;
    assert_eq!(status, 403);

    let (status, list) = f
        .call(Principal::Viewer, "GET", "/v2/approvals?state=all", "")
        .await;
    assert_eq!(status, 200);
    assert_eq!(ids(&list).len(), 2);
    let allowed: BTreeSet<String> = [
        "id",
        "rev",
        "kind",
        "state",
        "risk",
        "tainted",
        "created_at",
        "expires_at",
        "decided_at",
        "consumed_at",
        "session",
        "action_kinds",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    for item in list["approvals"].as_array().unwrap() {
        assert!(keys(item).is_subset(&allowed), "{item}");
        assert_eq!(item["session"].as_str().unwrap().len(), 8);
    }
    let (_, detail) = f
        .call(Principal::Viewer, "GET", &format!("/v2/approvals/{b}"), "")
        .await;
    assert!(keys(&detail["approval"]).is_subset(&allowed), "{detail}");

    for path in ["/v2/approvals".to_owned(), format!("/v2/approvals/{a}")] {
        assert_eq!(f.call(Principal::Tool, "GET", &path, "").await.0, 403);
    }
}

/// F04 §5.4: pending by default; `state`, `kind` and `session` filter;
/// newest first, `limit` and `before_rev` page; `counts.pending` counts
/// what the caller may see.
#[tokio::test]
async fn the_list_filters_pages_and_counts() {
    let f = Fixture::new().await;
    let mut asked = Vec::new();
    for n in 0..5 {
        asked.push(f.ask(f.mine, &["push", &n.to_string()]).await);
    }
    let (other, _) = f.ask(f.theirs, &["fetch"]).await;
    let (first, digest) = asked[0].clone();
    f.call(
        Principal::Operator,
        "POST",
        &format!("/v2/approvals/{first}/decide"),
        &json!({"decision":"deny","digest":digest,"surface":"cli"}).to_string(),
    )
    .await;

    let (_, list) = f
        .call(Principal::Operator, "GET", "/v2/approvals", "")
        .await;
    assert_eq!(ids(&list).len(), 5, "pending only");
    assert_eq!(list["counts"]["pending"], 5);
    assert!(!ids(&list).contains(&first));
    let (_, list) = f
        .call(Principal::Operator, "GET", "/v2/approvals?state=denied", "")
        .await;
    assert_eq!(ids(&list), std::slice::from_ref(&first));
    let (_, list) = f
        .call(Principal::Operator, "GET", "/v2/approvals?kind=change", "")
        .await;
    assert_eq!(ids(&list), Vec::<String>::new());
    let (_, list) = f
        .call(
            Principal::Operator,
            "GET",
            &format!("/v2/approvals?session={}", f.theirs),
            "",
        )
        .await;
    assert_eq!(ids(&list), std::slice::from_ref(&other));
    // The harness counts only its own; whose a session is, is asked once
    // per session and request (#287 review), not once per item.
    let before = f.owns_calls.load(std::sync::atomic::Ordering::SeqCst);
    let (_, list) = f
        .call(Principal::Harness, "GET", "/v2/approvals?state=all", "")
        .await;
    assert_eq!(list["counts"]["pending"], 4);
    assert_eq!(
        f.owns_calls.load(std::sync::atomic::Ordering::SeqCst) - before,
        2
    );

    // Pages of two, newest first, until no cursor.
    let mut seen = Vec::new();
    let mut path = "/v2/approvals?state=all&limit=2".to_owned();
    let mut last_rev = u64::MAX;
    loop {
        let (status, page) = f.call(Principal::Operator, "GET", &path, "").await;
        assert_eq!(status, 200, "{page}");
        for item in page["approvals"].as_array().unwrap() {
            let rev = item["rev"].as_u64().unwrap();
            assert!(rev < last_rev, "newest first");
            last_rev = rev;
        }
        seen.extend(ids(&page));
        match page["next_before_rev"].as_u64() {
            Some(before) => path = format!("/v2/approvals?state=all&limit=2&before_rev={before}"),
            None => break,
        }
    }
    assert_eq!(seen.len(), 6);
}

/// The query is strict: an unknown or repeated parameter, or a value out
/// of range, is 400.
#[tokio::test]
async fn queries_are_strict() {
    let f = Fixture::new().await;
    for query in [
        "colour=red",
        "state=pending&state=all",
        "state=open",
        "kind=tool",
        "wait_seconds=26",
        "limit=0",
        "limit=201",
        "since_rev=-1",
        "session=nope",
        "state",
        "state=a%20b",
    ] {
        let (status, body) = f
            .call(
                Principal::Operator,
                "GET",
                &format!("/v2/approvals?{query}"),
                "",
            )
            .await;
        assert_eq!(status, 400, "{query}: {body}");
        assert_eq!(body["error"], "bad_request");
    }
    let (status, _) = f
        .call(
            Principal::Operator,
            "GET",
            &format!("/v2/approvals/{}?limit=2", CallId::new()),
            "",
        )
        .await;
    assert_eq!(status, 400);
}

/// Long polls: a list whose `since_rev` is the current revision waits for
/// the next one; any other value answers at once. A pending item waits for
/// its decision.
#[tokio::test]
async fn long_polls_wait_for_the_next_change() {
    let f = Fixture::new().await;
    let (a, digest) = f.ask(f.mine, &["push"]).await;
    let (_, list) = f
        .call(Principal::Operator, "GET", "/v2/approvals", "")
        .await;
    let rev = list["rev"].as_u64().unwrap();

    // Behind or ahead (a restored state): at once.
    for since in [rev - 1, rev + 5] {
        let at = std::time::Instant::now();
        let (status, _) = f
            .call(
                Principal::Operator,
                "GET",
                &format!("/v2/approvals?since_rev={since}&wait_seconds=5"),
                "",
            )
            .await;
        assert_eq!(status, 200);
        assert!(at.elapsed() < Duration::from_secs(2), "{since}");
    }

    let at = std::time::Instant::now();
    let (polled, waited) = (
        format!("/v2/approvals?state=all&since_rev={rev}&wait_seconds=10"),
        format!("/v2/approvals/{a}?wait_seconds=10"),
    );
    let ((_, list), (_, item), (status, _)) = tokio::join!(
        f.call(Principal::Operator, "GET", &polled, ""),
        f.call(Principal::Operator, "GET", &waited, ""),
        async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            f.call(
                Principal::Operator,
                "POST",
                &format!("/v2/approvals/{a}/decide"),
                &approve(&digest),
            )
            .await
        }
    );
    assert_eq!(status, 200);
    let took = at.elapsed();
    assert!(
        took >= Duration::from_millis(300) && took < Duration::from_secs(5),
        "{took:?}"
    );
    assert!(list["rev"].as_u64().unwrap() > rev);
    assert_eq!(list["approvals"][0]["state"], "approved");
    assert_eq!(item["approval"]["state"], "approved");

    // Nothing happens: the wait ends at its limit with the same answer.
    let at = std::time::Instant::now();
    let (_, list) = f
        .call(
            Principal::Operator,
            "GET",
            &format!(
                "/v2/approvals?since_rev={}&wait_seconds=1",
                list["rev"].as_u64().unwrap()
            ),
            "",
        )
        .await;
    assert!(at.elapsed() >= Duration::from_millis(900));
    assert_eq!(list["approvals"], json!([]));
}

/// F04 §4.2: the body is at most 4 KiB with no unknown field and a
/// well-formed digest and note; during a stop only a denial; the origin
/// check refuses an operator on the control socket from the agent's
/// surface (not the host, not the host listener); the broker's own checks
/// stay.
#[tokio::test]
async fn decisions_follow_the_steps_of_f04() {
    let mut f = Fixture::new().await;
    let (a, digest) = f.ask(f.mine, &["push"]).await;
    let path = format!("/v2/approvals/{a}/decide");
    let bad = [
        format!("{{\"pad\":\"{}\"}}", "x".repeat(5000)),
        json!({"decision":"approve","digest":digest,"surface":"cli","extra":1}).to_string(),
        json!({"decision":"approve","digest":digest.to_uppercase(),"surface":"cli"}).to_string(),
        json!({"decision":"approve","digest":"abc","surface":"cli"}).to_string(),
        json!({"decision":"deny","digest":digest,"surface":"cli","note":"n".repeat(501)})
            .to_string(),
        json!({"decision":"maybe","digest":digest,"surface":"cli"}).to_string(),
        json!({"decision":"deny","digest":digest,"surface":"cli","scope":"once"}).to_string(),
        json!({"decision":"approve","digest":digest,"surface":"macos"}).to_string(),
    ];
    for body in &bad {
        let (status, reply) = f.call(Principal::Operator, "POST", &path, body).await;
        assert_eq!(status, 400, "{body}: {reply}");
    }
    // Not a person: refused before anything about the item shows.
    for who in [Principal::Harness, Principal::Viewer, Principal::Tool] {
        assert_eq!(f.call(who, "POST", &path, &approve(&digest)).await.0, 403);
    }
    // Wrong digest.
    let (status, reply) = f
        .call(
            Principal::Operator,
            "POST",
            &path,
            &approve(&"0".repeat(64)),
        )
        .await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (409, Some("approval_digest_mismatch"))
    );

    // The emergency stop: no approval, a denial still goes through.
    f.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, reply) = f
        .call(Principal::Operator, "POST", &path, &approve(&digest))
        .await;
    assert_eq!((status, reply["error"].as_str()), (503, Some("stopped")));
    f.stopped.store(false, std::sync::atomic::Ordering::SeqCst);

    // From the agent's surface: refused with the evidence, and the item
    // stays pending. The host, and the operator on another listener, are
    // not checked.
    f.origin = |pid, _, facts| {
        (pid == Some(4242) && facts.agents == [951, 1000])
            .then(|| "controlling tty /dev/pts/3 owned by uid 1000".into())
    };
    let (status, reply) = f
        .call(Principal::Operator, "POST", &path, &approve(&digest))
        .await;
    assert_eq!(status, 403, "{reply}");
    assert_eq!(reply["details"]["reason"], "agent_surface");
    assert_eq!(
        reply["details"]["evidence"],
        "controlling tty /dev/pts/3 owned by uid 1000"
    );
    let (_, item) = f
        .call(
            Principal::Operator,
            "GET",
            &format!("/v2/approvals/{a}"),
            "",
        )
        .await;
    assert_eq!(item["approval"]["state"], "pending");
    let (status, reply) = f
        .call_as(
            caller(Principal::Host, ListenerKind::Host),
            "POST",
            &path,
            &json!({"decision":"approve","digest":digest,"surface":"macos","scope":"once"})
                .to_string(),
        )
        .await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["approval"]["decided_by"]["principal"], "host");
    assert_eq!(reply["approval"]["decided_by"]["listener"], "host");
    // Decided: a second decision conflicts.
    f.origin = |_, _, _| None;
    let (status, reply) = f
        .call(Principal::Operator, "POST", &path, &approve(&digest))
        .await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (409, Some("revision_conflict"))
    );
    assert_eq!(reply["details"]["state"], "approved");
    // Unknown item.
    let (status, _) = f
        .call(
            Principal::Operator,
            "POST",
            &format!("/v2/approvals/{}/decide", CallId::new()),
            &approve(&digest),
        )
        .await;
    assert_eq!(status, 404);
}

/// `POST …/cancel` (gate pre giving up): the harness for its own sessions,
/// operator and host for any; the body is `{}` or nothing; the cause is
/// `abandoned`; a decided item stays decided.
#[tokio::test]
async fn cancellation_is_for_the_waiting_side() {
    let f = Fixture::new().await;
    let (a, _) = f.ask(f.mine, &["push"]).await;
    let (b, _) = f.ask(f.theirs, &["fetch"]).await;
    let (c, digest) = f.ask(f.theirs, &["pull"]).await;
    let cancel = |id: &str| format!("/v2/approvals/{id}/cancel");

    assert_eq!(
        f.call(Principal::Harness, "POST", &cancel(&b), "{}")
            .await
            .0,
        404
    );
    for who in [Principal::Viewer, Principal::Tool] {
        assert_eq!(f.call(who, "POST", &cancel(&a), "{}").await.0, 403);
    }
    let (status, _) = f
        .call(
            Principal::Harness,
            "POST",
            &cancel(&a),
            r#"{"why":"timeout"}"#,
        )
        .await;
    assert_eq!(status, 400);
    let (status, reply) = f.call(Principal::Harness, "POST", &cancel(&a), "{}").await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["approval"]["state"], "cancelled");
    assert_eq!(reply["approval"]["cancel_cause"], "abandoned");
    let (status, reply) = f.call(Principal::Operator, "POST", &cancel(&b), "").await;
    assert_eq!(
        (status, reply["approval"]["state"].as_str()),
        (200, Some("cancelled"))
    );

    f.call(
        Principal::Operator,
        "POST",
        &format!("/v2/approvals/{c}/decide"),
        &approve(&digest),
    )
    .await;
    let (status, reply) = f.call(Principal::Host, "POST", &cancel(&c), "{}").await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (409, Some("revision_conflict"))
    );
}

/// #287 review: until `maintain` runs on a timer, an item past its time is
/// expired before anyone is shown it: never listed or counted as pending,
/// never cancelled, and its long poll ends as expired.
#[tokio::test]
async fn overdue_items_are_expired_not_pending() {
    let f = Fixture::new().await;
    let req = request(f.mine, &["push"]);
    let id = match f
        .broker
        .request(req, Utc::now() - chrono::TimeDelta::hours(1))
        .await
        .unwrap()
    {
        Requested::Asked(id) => id.to_string(),
        other @ Requested::Refused { .. } => panic!("{other:?}"),
    };
    let (_, list) = f
        .call(Principal::Operator, "GET", "/v2/approvals", "")
        .await;
    assert_eq!(list["approvals"], json!([]));
    assert_eq!(list["counts"]["pending"], 0);
    let (_, list) = f
        .call(
            Principal::Operator,
            "GET",
            "/v2/approvals?state=expired",
            "",
        )
        .await;
    assert_eq!(ids(&list), std::slice::from_ref(&id));
    let (status, reply) = f
        .call(
            Principal::Harness,
            "POST",
            &format!("/v2/approvals/{id}/cancel"),
            "{}",
        )
        .await;
    assert_eq!(
        (status, reply["details"]["state"].as_str()),
        (409, Some("expired"))
    );
    let at = std::time::Instant::now();
    let (_, item) = f
        .call(
            Principal::Operator,
            "GET",
            &format!("/v2/approvals/{id}?wait_seconds=5"),
            "",
        )
        .await;
    assert_eq!(item["approval"]["state"], "expired");
    assert!(at.elapsed() < Duration::from_secs(2));
}

/// 00 §8: every wire shape has its golden (#287 review). One decided item
/// as each audience sees it, alone and in a list, and the list's envelope
/// (ids and times replaced, as they differ on every run). The item is the
/// broker's own, asked with the kernel's full account (`details` as the
/// broker writes it: reasons with their texts, taint sources and how many
/// were not kept, origin, mode, `confirms_for_session`, `ask_stats`),
/// then decided: never a shape written by hand (#298 review).
#[tokio::test]
async fn the_wire_shapes_are_golden() {
    use andromeda_daemon::approvals::{Decide, DecidedBy, Decision};
    use andromeda_daemon::approvals_api::{Audience, render};
    let session: SessionId =
        serde_json::from_value(json!("7979a783-3202-4c37-81e0-5504bb5f6049")).unwrap();
    let call: CallId =
        serde_json::from_value(json!("c41d0e77-5b1a-4a8e-9f63-2b7f1d0a9e45")).unwrap();
    let mut req = request(session, &["push", "origin", "main"]);
    req.call = call;
    req.subject.call = call;
    req.subject.actions.push(
        serde_json::from_value(
            json!({"kind": "network_request", "host": "github.com", "port": 443}),
        )
        .unwrap(),
    );
    req.tainted = true;
    req.subject.tainted = true;
    req.summary = "git push origin main".into();
    req.details = serde_json::from_value::<CallDetailsJson>(json!({
        "reasons": [{"code": "needs_confirmation", "message": "github.com:443 is not on the allowlist"}],
        "taint_sources": [{"kind": "web", "reference": "https://example.com/post",
                           "call": "a1d0e77c-5b1a-4a8e-9f63-2b7f1d0a9e45", "at": "2026-12-03T15:01:12Z"}],
        "taint_dropped": 2,
        "session_origin": {"origin": "interactive"},
        "envelope_mode": "auto",
    }))
    .unwrap()
    .into_details();
    req.confirms = vec!["host github.com:443 (grant 7979a783)".into()];
    req.digest = approval_digest(&req.subject);
    let digest = req.digest.clone();
    let asked_at: chrono::DateTime<Utc> = "2026-12-03T15:12:11Z".parse().unwrap();
    let views = Fixture::new().await;
    let Requested::Asked(id) = views.broker.request(req, asked_at).await.unwrap() else {
        panic!("not asked");
    };
    views
        .broker
        .decide(
            id,
            Decide {
                decision: Decision::Approve,
                digest,
                scope: None,
                note: Some("looks right".into()),
                by: DecidedBy {
                    principal: Principal::Operator,
                    surface: "cli".into(),
                    uid: Some(1001),
                    listener: Some("control".into()),
                },
                stopped: false,
            },
            asked_at + chrono::TimeDelta::seconds(51),
        )
        .await
        .unwrap();
    let item = views.broker.get(id).unwrap();
    let mut views = json!({
        "operator": render(&item, Audience::Full, false),
        "operator_list_item": render(&item, Audience::Full, true),
        "harness": render(&item, Audience::Harness, false),
        "harness_list_item": render(&item, Audience::Harness, true),
        "viewer": render(&item, Audience::Viewer, false),
    });
    for view in views.as_object_mut().unwrap().values_mut() {
        assert_eq!(view["id"], json!(id));
        view["id"] = json!("<id>");
    }

    let f = Fixture::new().await;
    f.ask(f.mine, &["push"]).await;
    let (_, mut envelope) = f
        .call(Principal::Operator, "GET", "/v2/approvals", "")
        .await;
    for item in envelope["approvals"].as_array_mut().unwrap() {
        for (key, placeholder) in [
            ("id", "<id>"),
            ("session", "<session>"),
            ("call", "<call>"),
            ("digest", "<digest>"),
            ("created_at", "<time>"),
            ("expires_at", "<time>"),
        ] {
            item[key] = json!(placeholder);
        }
    }
    let golden = json!({"views": views, "list": envelope});
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/approvals_api.json"
    );
    if std::env::var_os("ANDROMEDA_UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_string_pretty(&golden).unwrap() + "\n").unwrap();
    }
    let expected: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(golden, expected);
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

/// Check 2 (F04 §6.2.2, #287 re-review): the origin check gets the
/// helper's cgroup base as it is at each decision, through one router
/// whose state was built before the base changed (the link reconnects,
/// and a new handshake may report another base).
#[tokio::test]
async fn check_2_gets_the_helpers_cgroup_base_at_each_decision() {
    let mut f = Fixture::new().await;
    f.origin = |_, _, facts| {
        facts
            .cgroup_base
            .as_ref()
            .map(|base| format!("cgroup below {base}"))
    };
    let router = f.router(caller(Principal::Operator, ListenerKind::Control));
    let path = format!("/v2/approvals/{}/decide", CallId::new());
    let body = approve(&"0".repeat(64));
    // No base (no helper, or cgroups not delegated): check 2 has no
    // evidence, and the unknown item is not found.
    let (status, _) = send(router.clone(), "POST", &path, &body).await;
    assert_eq!(status, 404);
    *f.cgroup_base.lock().unwrap() = Some("/sys/fs/cgroup/system.slice/andromeda".into());
    let (status, reply) = send(router.clone(), "POST", &path, &body).await;
    assert_eq!(status, 403, "{reply}");
    assert_eq!(
        reply["details"]["evidence"],
        "cgroup below /sys/fs/cgroup/system.slice/andromeda"
    );
    *f.cgroup_base.lock().unwrap() = None;
    let (status, _) = send(router, "POST", &path, &body).await;
    assert_eq!(status, 404);
}

/// Check 2's evidence from a handshake: the base only when the helper's
/// cgroups are delegated; an undelegated helper's own cgroup is no
/// spawn's; no handshake, no base.
#[test]
fn only_a_delegated_helpers_cgroup_base_is_evidence() {
    use andromeda_daemon::approvals_api::delegated_cgroup_base;
    use andromeda_executor::proto::{HelloOk, HelperCapabilities};
    let mut wire: Value = serde_json::from_str(include_str!(
        "../../andromeda-executor/tests/golden/hello_ok.json"
    ))
    .unwrap();
    wire.as_object_mut().unwrap().remove("type");
    let hello: HelloOk = serde_json::from_value(wire).unwrap();
    let mut caps: HelperCapabilities = *hello.capabilities.unwrap();
    caps.cgroup.base = Some("/sys/fs/cgroup/system.slice/andromeda".into());
    caps.cgroup.delegated = true;
    assert_eq!(
        delegated_cgroup_base(Some(&caps)).as_deref(),
        Some("/sys/fs/cgroup/system.slice/andromeda")
    );
    caps.cgroup.delegated = false;
    assert_eq!(delegated_cgroup_base(Some(&caps)), None);
    assert_eq!(delegated_cgroup_base(None), None);
}

/// #441 review: as `andromedad` routes it, the harness's listing asks the
/// session service whether it owns each item's session
/// (`SessionService::harness_owns`), which reads a closed session's whole
/// log on the blocking pool under `COLD_READS`, never on an async thread
/// and never beside another whole-log read. While whole-log reads are held
/// two listings wait, with one read in flight between them; once they go
/// each lists the item of the harness's own closed session (cancelled by
/// its close, so `state=all`) and not the kernel's, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_harness_listing_reads_closed_logs_under_the_cold_read_permit() {
    use andromeda_core::SessionOrigin;
    use andromeda_runtime::sessions::{CreateSession, SessionService, SessionView};
    /// Lets the held reads go when dropped, also when the test fails.
    struct Held(SessionService);
    impl Drop for Held {
        fn drop(&mut self) {
            self.0.hold_whole_log_reads(false);
        }
    }
    let Some(f) = support::Fixture::new() else {
        return; // running as root: the kernel account can never be root
    };
    let kernel = f.boot().await.unwrap();
    let svc = kernel.session_service.clone().unwrap();
    let mut items = Vec::new();
    for by in [Principal::Harness, Principal::Kernel] {
        let created = svc
            .create(
                by,
                CreateSession {
                    origin: SessionOrigin::Interactive,
                    requested_mode: None,
                    client_ref: None,
                },
                Utc::now(),
            )
            .await
            .unwrap();
        let SessionView::Full(view) = created.view else {
            panic!("a new session is readable");
        };
        let Requested::Asked(item) = kernel
            .approvals
            .request(request(view.id, &["push"]), Utc::now())
            .await
            .unwrap()
        else {
            panic!("refused");
        };
        svc.close(Principal::Operator, view.id, None, Utc::now())
            .await
            .unwrap();
        items.push(item.to_string());
    }
    let router = kernel.control_router();
    let lisa = f.me + 1;
    svc.hold_whole_log_reads(true);
    let held = Held(svc.clone());
    let listings: Vec<_> = (0..2)
        .map(|_| {
            let router = router.clone();
            tokio::spawn(async move {
                support::call(&router, lisa, "GET", "/v2/approvals?state=all", "").await
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(svc.cold_reads_now(), 1, "one read holds the permit");
    assert!(listings.iter().all(|l| !l.is_finished()), "both wait");
    drop(held);
    for listing in listings {
        let (status, body) = listing.await.unwrap();
        assert_eq!(status, 200, "{body}");
        assert_eq!(ids(&body), [items[0].clone()], "{body}");
    }
    assert_eq!(svc.cold_reads_at_once(), 1);
}
