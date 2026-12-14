//! The six session endpoints of T03 §4.8 (release item 42, PR A) through
//! the booted kernel's control router: the real session service, approvals
//! broker and stored secrets, the endpoint table in front. LISA (`lisa`,
//! uid `me + 1`) is the harness, `alice` (`me + 3`) the operator, `agent`
//! (`me + 2`) a tool; the viewer is the viewer socket's router.
#![cfg(unix)]

mod support;

use andromeda_daemon::boot::Booted;
use andromeda_runtime::sessions::KernelContext as _;
use chrono::Utc;
use serde_json::{Value, json};
use support::{Fixture, call};

fn harness(f: &Fixture) -> u32 {
    f.me + 1
}

fn tool(f: &Fixture) -> u32 {
    f.me + 2
}

fn operator(f: &Fixture) -> u32 {
    f.me + 3
}

/// The posture under which a network request is asked about rather than
/// refused (as `tests/boot.rs` sets it).
fn isolated(kernel: &Booted) {
    let posture: andromeda_core::Posture = serde_json::from_value(json!({
        "kind":"disposable","boundary":"vm","principal_separation":"full",
        "egress_control":"enforced","sandbox_backend":"linux","sandbox_features":[],
        "personal_mounts":[],"cpu_limit_millis":null,"memory_limit_bytes":null,
        "degraded":[],"determined_at":Utc::now()}))
    .unwrap();
    let snap = kernel.context.snapshot();
    kernel
        .context
        .replace(andromeda_runtime::sessions::ContextSnapshot {
            posture_digest: posture.digest().unwrap(),
            posture: std::sync::Arc::new(posture),
            ..(*snap).clone()
        });
}

/// `POST /v2/sessions` as LISA for `client_ref`: the status and session.
async fn open(f: &Fixture, router: &axum::Router, client_ref: &str) -> (u16, Value) {
    let body = json!({"origin": {"origin": "interactive"}, "client_ref": client_ref});
    let (status, value) = call(
        router,
        harness(f),
        "POST",
        "/v2/sessions",
        &body.to_string(),
    )
    .await;
    (status, value["session"].clone())
}

fn fetch(call: &str) -> String {
    json!({"call": call, "tool": "web_fetch", "summary": "fetch the page",
        "input_digest": "e".repeat(64),
        "actions": [{"kind": "network_request", "host": "api.example.com", "port": 443}]})
    .to_string()
}

fn read(call: &str) -> String {
    json!({"call": call, "tool": "think", "summary": "think it over",
        "input_digest": "f".repeat(64),
        "actions": [{"kind": "reason"}]})
    .to_string()
}

fn run_tests(call: &str) -> String {
    json!({"call": call, "tool": "bash", "summary": "run the tests",
        "input_digest": "a".repeat(64),
        "actions": [{"kind": "execute", "program": "cargo", "args": ["test"], "cwd": "/workspace",
            "env": {"mode": "minimal"}, "network": "none", "write_roots": [],
            "limits": {"wall_seconds": 60, "cpu_seconds": null, "memory_bytes": null,
                "max_processes": null, "output_bytes": 1024}}]})
    .to_string()
}

fn new_call() -> String {
    andromeda_core::CallId::new().to_string()
}

/// The operator decides `approval` through `/v2/approvals/{id}/decide`.
async fn decide(f: &Fixture, router: &axum::Router, approval: &str, decision: &str) {
    let (status, item) = call(
        router,
        operator(f),
        "GET",
        &format!("/v2/approvals/{approval}"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{item}");
    let digest = item["approval"]["digest"].as_str().unwrap();
    let body = json!({"decision": decision, "digest": digest, "surface": "cli"}).to_string();
    let (status, decided) = call(
        router,
        operator(f),
        "POST",
        &format!("/v2/approvals/{approval}/decide"),
        &body,
    )
    .await;
    assert_eq!(status, 200, "{decided}");
}

/// T03 §4.8: a session for a `client_ref` is created (201), found again
/// (200), read back, and its calls decided: an allow; an ask that the
/// operator approves through `/v2/approvals`, after which the same call is
/// allowed; an ask that is denied, after which it is refused; and a call
/// the posture refuses outright (200 `deny`, 00 §4.4).
#[tokio::test]
async fn sessions_decide_their_calls_through_the_router() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    // Decisions here come from peers with no PID: the origin check that
    // keeps an agent from approving its own call is replaced (as in
    // `approvals_are_served_and_decisions_check_their_origin`).
    kernel.origin_check = |_, _, _| None;
    let router = kernel.control_router();
    let (status, session) = open(&f, &router, "lisa:conv_1").await;
    assert_eq!(status, 201, "{session}");
    let id = session["id"].as_str().unwrap().to_owned();
    assert_eq!(session["client_ref"], "lisa:conv_1");
    assert_eq!(session["state"], "open");
    let (status, again) = open(&f, &router, "lisa:conv_1").await;
    assert_eq!(status, 200, "found by its client_ref");
    assert_eq!(again["id"], session["id"]);
    // The gate's other origin (`gate prompt` and heartbeat runs).
    let heartbeat = json!({"origin": {"origin": "heartbeat"}, "client_ref": "lisa:hb_1"});
    let (status, hb) = call(
        &router,
        harness(&f),
        "POST",
        "/v2/sessions",
        &heartbeat.to_string(),
    )
    .await;
    assert_eq!(status, 201, "{hb}");
    let (status, got) = call(
        &router,
        harness(&f),
        "GET",
        &format!("/v2/sessions/{id}?calls=0"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{got}");
    assert_eq!(got["session"]["id"], session["id"]);
    let authorize = format!("/v2/sessions/{id}/authorize");

    // The posture in force refuses an execute: 200 deny.
    let (status, denied) = call(
        &router,
        harness(&f),
        "POST",
        &authorize,
        &run_tests(&new_call()),
    )
    .await;
    assert_eq!(status, 200, "{denied}");
    assert_eq!(denied["effect"], "deny", "{denied}");

    isolated(&kernel);
    let (status, allowed) =
        call(&router, harness(&f), "POST", &authorize, &read(&new_call())).await;
    assert_eq!(status, 200, "{allowed}");
    assert_eq!(allowed["effect"], "allow", "{allowed}");

    // Asked, approved, then allowed.
    let fetch_call = new_call();
    let (status, asked) = call(
        &router,
        harness(&f),
        "POST",
        &authorize,
        &fetch(&fetch_call),
    )
    .await;
    assert_eq!(status, 200, "{asked}");
    assert_eq!(asked["effect"], "ask", "{asked}");
    decide(&f, &router, asked["approval"].as_str().unwrap(), "approve").await;
    let (_, after) = call(
        &router,
        harness(&f),
        "POST",
        &authorize,
        &fetch(&fetch_call),
    )
    .await;
    assert_eq!(after["effect"], "allow", "{after}");

    // Asked, denied, then refused.
    let refused_call = new_call();
    let (_, asked) = call(
        &router,
        harness(&f),
        "POST",
        &authorize,
        &fetch(&refused_call),
    )
    .await;
    assert_eq!(asked["effect"], "ask", "{asked}");
    decide(&f, &router, asked["approval"].as_str().unwrap(), "deny").await;
    let (_, after) = call(
        &router,
        harness(&f),
        "POST",
        &authorize,
        &fetch(&refused_call),
    )
    .await;
    assert_eq!(after["effect"], "deny", "{after}");
    kernel.stop("test").await;
}

/// An allowed call's outcome is recorded, a taint source added, and the
/// session closed (idempotently: the second close has no `audit_seq`).
#[tokio::test]
async fn outcomes_taint_and_close_through_the_router() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    isolated(&kernel);
    let router = kernel.control_router();
    let (_, session) = open(&f, &router, "lisa:conv_2").await;
    let id = session["id"].as_str().unwrap().to_owned();
    let read_call = new_call();
    let (_, allowed) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/authorize"),
        &read(&read_call),
    )
    .await;
    assert_eq!(allowed["effect"], "allow", "{allowed}");
    let outcome = json!({"call": read_call, "status": "succeeded",
        "started_at": "2026-12-14T01:00:00Z", "finished_at": "2026-12-14T01:00:01Z",
        "output_bytes": 12, "evidence": []});
    let (status, recorded) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/outcomes"),
        &outcome.to_string(),
    )
    .await;
    assert_eq!(status, 200, "{recorded}");
    assert_eq!(
        (recorded["recorded"].clone(), recorded["authorized"].clone()),
        (json!(true), json!(true))
    );
    let taint = json!({"sources": [{"kind": "web", "reference": "https://example.com/post/1", "call": read_call}]});
    let (status, tainted) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/taint"),
        &taint.to_string(),
    )
    .await;
    assert_eq!(status, 200, "{tainted}");
    assert_eq!(tainted["tainted"], true);
    // The gate's own form: an `unknown` source with no call (T11 §4.7).
    let unknown = json!({"sources": [{"kind": "unknown", "reference": "lisa:surface"}]});
    let (status, tainted) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/taint"),
        &unknown.to_string(),
    )
    .await;
    assert_eq!(status, 200, "{tainted}");
    let close = format!("/v2/sessions/{id}/close");
    let (status, closed) = call(
        &router,
        harness(&f),
        "POST",
        &close,
        r#"{"message":"LISA session ended"}"#,
    )
    .await;
    assert_eq!(status, 200, "{closed}");
    assert_eq!(closed["state"], "closed");
    assert!(closed["audit_seq"].is_u64(), "{closed}");
    let (status, again) = call(&router, operator(&f), "POST", &close, "").await;
    assert_eq!(
        status, 200,
        "an operator may close it too; empty body is {{}}"
    );
    assert_eq!(again["audit_seq"], Value::Null, "already closed");
    // A closed session refuses new calls (200 deny), as T03 §4.8 says.
    let (status, late) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/authorize"),
        &read(&new_call()),
    )
    .await;
    assert_eq!(status, 200, "{late}");
    assert_eq!(late["effect"], "deny", "{late}");
    kernel.stop("test").await;
}

/// The endpoint table's principals: a tool and the viewer are refused
/// everywhere; the operator may read and close but not create, authorize,
/// report or taint; LISA may not read a session it did not create (403,
/// the session service's `may_see`).
#[tokio::test]
async fn only_the_tables_principals_reach_the_session_endpoints() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let (_, session) = open(&f, &router, "lisa:conv_3").await;
    let id = session["id"].as_str().unwrap().to_owned();
    let create = json!({"origin": {"origin": "interactive"}}).to_string();
    let rows: Vec<(&str, String, String)> = vec![
        ("POST", "/v2/sessions".into(), create.clone()),
        ("GET", format!("/v2/sessions/{id}"), String::new()),
        (
            "POST",
            format!("/v2/sessions/{id}/authorize"),
            read(&new_call()),
        ),
        ("POST", format!("/v2/sessions/{id}/outcomes"), "{}".into()),
        ("POST", format!("/v2/sessions/{id}/taint"), "{}".into()),
        ("POST", format!("/v2/sessions/{id}/close"), "{}".into()),
    ];
    for (method, path, body) in &rows {
        let (status, refused) = call(&router, tool(&f), method, path, body).await;
        assert_eq!(status, 403, "tool {method} {path}: {refused}");
        let (status, refused) =
            call(&kernel.viewer_router(), operator(&f), method, path, body).await;
        assert_eq!(status, 403, "viewer {method} {path}: {refused}");
    }
    for i in [0, 2, 3, 4] {
        let (method, path, body) = &rows[i];
        let (status, refused) = call(&router, operator(&f), method, path, body).await;
        assert_eq!(status, 403, "operator {method} {path}: {refused}");
    }
    let (status, read_back) = call(
        &router,
        operator(&f),
        "GET",
        &format!("/v2/sessions/{id}"),
        "",
    )
    .await;
    assert_eq!(status, 200, "operators read every session: {read_back}");
    // The operator's own session is not LISA's to see.
    let svc = kernel.session_service.clone().unwrap();
    let theirs = svc
        .create(
            andromeda_core::Principal::Kernel,
            andromeda_runtime::sessions::CreateSession {
                origin: andromeda_core::SessionOrigin::Heartbeat,
                requested_mode: None,
                client_ref: None,
            },
            Utc::now(),
        )
        .await;
    if let Ok(created) = theirs {
        let andromeda_runtime::sessions::SessionView::Full(view) = created.view else {
            panic!("not a full view");
        };
        let (status, _) = call(
            &router,
            harness(&f),
            "GET",
            &format!("/v2/sessions/{}", view.id),
            "",
        )
        .await;
        // The service's own answer, pinned by the runtime's error golden
        // (`may_see`): 403 for a session the harness did not create.
        assert_eq!(status, 403, "the harness sees only sessions it created");
    }
    kernel.stop("test").await;
}

/// The errors: an unknown session (404), an ID that is none (400), a body
/// that does not parse or carries an unknown field (400), a query that is
/// not `calls` (400), and a body over the table's limit (400
/// `body_too_large`, before any handler).
#[tokio::test]
async fn the_session_endpoints_answer_their_errors() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let unknown = andromeda_core::SessionId::new();
    let (status, missing) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{unknown}/authorize"),
        &read(&new_call()),
    )
    .await;
    assert_eq!(status, 404, "{missing}");
    assert_eq!(missing["error"], "not_found");
    let (status, _) = call(&router, harness(&f), "GET", "/v2/sessions/not-an-id", "").await;
    assert_eq!(status, 400);
    let (status, bad) = call(
        &router,
        harness(&f),
        "POST",
        "/v2/sessions",
        r#"{"origin":{"origin":"interactive"},"extra":1}"#,
    )
    .await;
    assert_eq!(
        (status, bad["error"].clone()),
        (400, json!("bad_request")),
        "{bad}"
    );
    let (_, session) = open(&f, &router, "lisa:conv_4").await;
    let id = session["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &router,
        harness(&f),
        "GET",
        &format!("/v2/sessions/{id}?events=3"),
        "",
    )
    .await;
    assert_eq!(status, 400, "only calls");
    let (status, _) = call(
        &router,
        harness(&f),
        "GET",
        &format!("/v2/sessions/{id}?calls=x"),
        "",
    )
    .await;
    assert_eq!(status, 400, "calls is an integer");
    let (status, _) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/outcomes"),
        r#"{"call":"nope"}"#,
    )
    .await;
    assert_eq!(status, 400);
    let huge = format!(r#"{{"message":"{}"}}"#, "x".repeat(2 * 1024 * 1024));
    let (status, too_large) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/close"),
        &huge,
    )
    .await;
    assert_eq!(status, 400, "{too_large}");
    assert_eq!(too_large["details"]["reason"], "body_too_large");
    kernel.stop("test").await;
}

/// T04-5 through the router: a value stored through `/v2/secrets` refuses
/// a session whose `client_ref` carries it (400 naming the secret, never
/// its value), as the session service's scan of harness text does.
#[tokio::test]
async fn stored_secrets_in_harness_text_are_refused_through_the_router() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let value = "sk-test-0123456789abcdef";
    let put = call(
        &router,
        operator(&f),
        "PUT",
        "/v2/secrets/anthropic_api_key",
        &json!({"value": value, "source": "stdin"}).to_string(),
    )
    .await;
    assert_eq!(put.0, 201, "{}", put.1);
    let body = json!({"origin": {"origin": "interactive"}, "client_ref": format!("ref:{value}")});
    let (status, refused) = call(
        &router,
        harness(&f),
        "POST",
        "/v2/sessions",
        &body.to_string(),
    )
    .await;
    assert_eq!(status, 400, "{refused}");
    assert!(
        refused["message"]
            .as_str()
            .unwrap()
            .contains("anthropic_api_key"),
        "{refused}"
    );
    assert!(
        !refused.to_string().contains(value),
        "the value never comes back"
    );
    kernel.stop("test").await;
}
