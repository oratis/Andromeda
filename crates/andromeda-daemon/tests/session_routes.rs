//! The session endpoints of T03 §4.8 (release item 42) through the booted
//! kernel's control router: the real session service, approvals broker and
//! stored secrets, the endpoint table in front. LISA (`lisa`, uid `me + 1`)
//! is the harness, `alice` (`me + 3`) the operator, `agent` (`me + 2`) a
//! tool; the viewer and the host are their sockets' routers. The bodies
//! are the ones Track C's clients send: `andromeda gate` (open, outcomes by
//! `match`, close), the shim's and the MCP server's claims.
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

/// An executor that attests a sandbox (as the runtime's tests have it), so
/// an execute in the workspace is asked about rather than refused for the
/// isolation this host lacks.
fn sandboxed(kernel: &Booted) {
    let attestation: andromeda_core::IsolationAttestation = serde_json::from_value(
        json!({"level":"sandbox","features":[],"boundary":"vm","backend":"linux-landlock"}),
    )
    .unwrap();
    let snap = kernel.context.snapshot();
    kernel
        .context
        .replace(andromeda_runtime::sessions::ContextSnapshot {
            executor: std::sync::Arc::new(attestation),
            ..(*snap).clone()
        });
}

/// A harness that attests a sandbox (as the runtime's tests have it), so a
/// write outside the workspace is asked about rather than refused for the
/// isolation this host lacks (a harness write is checked against the
/// harness's isolation, T02 step 7).
fn harness_sandboxed(kernel: &Booted) {
    let attestation: andromeda_core::IsolationAttestation = serde_json::from_value(
        json!({"level":"sandbox","features":[],"boundary":"vm","backend":"linux-landlock"}),
    )
    .unwrap();
    let snap = kernel.context.snapshot();
    kernel
        .context
        .replace(andromeda_runtime::sessions::ContextSnapshot {
            harness: std::sync::Arc::new(attestation),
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

/// A call that asks: a write outside the workspace that no grant covers.
/// A harness `network_request` to a host off LISA's list is refused
/// `no_grant` instead (release item 56 (c)), so it no longer asks.
fn uncovered_write(call: &str) -> String {
    json!({"call": call, "tool": "write_file", "summary": "write the report",
        "input_digest": "e".repeat(64),
        "actions": [{"kind": "write_file", "path": "/srv/api"}]})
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
    harness_sandboxed(&kernel);
    let (status, allowed) =
        call(&router, harness(&f), "POST", &authorize, &read(&new_call())).await;
    assert_eq!(status, 200, "{allowed}");
    assert_eq!(allowed["effect"], "allow", "{allowed}");

    // Asked, approved, then allowed.
    let write_call = new_call();
    let (status, asked) = call(
        &router,
        harness(&f),
        "POST",
        &authorize,
        &uncovered_write(&write_call),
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
        &uncovered_write(&write_call),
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
        &uncovered_write(&refused_call),
    )
    .await;
    assert_eq!(asked["effect"], "ask", "{asked}");
    decide(&f, &router, asked["approval"].as_str().unwrap(), "deny").await;
    let (_, after) = call(
        &router,
        harness(&f),
        "POST",
        &authorize,
        &uncovered_write(&refused_call),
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
/// everywhere; the operator may read, list and close but not create,
/// authorize, report, taint or claim; LISA may not list.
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
        ("POST", "/v2/sessions/claim".into(), "{}".into()),
        ("GET", "/v2/sessions".into(), String::new()),
    ];
    for (method, path, body) in &rows {
        let (status, refused) = call(&router, tool(&f), method, path, body).await;
        assert_eq!(status, 403, "tool {method} {path}: {refused}");
        let (status, refused) =
            call(&kernel.viewer_router(), operator(&f), method, path, body).await;
        assert_eq!(status, 403, "viewer {method} {path}: {refused}");
    }
    for i in [0, 2, 3, 4, 6] {
        let (method, path, body) = &rows[i];
        let (status, refused) = call(&router, operator(&f), method, path, body).await;
        assert_eq!(status, 403, "operator {method} {path}: {refused}");
    }
    let (status, refused) = call(&router, harness(&f), "GET", "/v2/sessions", "").await;
    assert_eq!(status, 403, "LISA does not list sessions: {refused}");
    let (status, read_back) = call(
        &router,
        operator(&f),
        "GET",
        &format!("/v2/sessions/{id}"),
        "",
    )
    .await;
    assert_eq!(status, 200, "operators read every session: {read_back}");
    kernel.stop("test").await;
}

/// A heartbeat session the kernel created (not LISA): its ID.
async fn kernels_session(kernel: &Booted) -> String {
    let created = kernel
        .session_service
        .clone()
        .unwrap()
        .create(
            andromeda_core::Principal::Kernel,
            andromeda_runtime::sessions::CreateSession {
                origin: andromeda_core::SessionOrigin::Heartbeat,
                requested_mode: None,
                client_ref: None,
            },
            Utc::now(),
        )
        .await
        .expect("the kernel creates a heartbeat session");
    let andromeda_runtime::sessions::SessionView::Full(view) = created.view else {
        panic!("not a full view");
    };
    view.id.to_string()
}

/// A session the kernel created is not LISA's: reading, tainting and
/// closing it are 403 (the service's `may_see`, pinned by the runtime's
/// error golden); authorizing in it and reporting to it are 404 (the
/// session "does not exist or is not the caller's", T03 §4.8). The
/// operator and the host read it, and the operator closes an open LISA
/// session.
#[tokio::test]
async fn sessions_another_principal_created_are_not_the_harnesss() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    isolated(&kernel);
    let router = kernel.control_router();
    let theirs = kernels_session(&kernel).await;
    let taint = json!({"sources": [{"kind": "unknown", "reference": "lisa:surface"}]}).to_string();
    let outcome = json!({"call": new_call(), "status": "succeeded"}).to_string();
    for (method, path, body, want) in [
        ("GET", format!("/v2/sessions/{theirs}"), String::new(), 403),
        ("POST", format!("/v2/sessions/{theirs}/taint"), taint, 403),
        (
            "POST",
            format!("/v2/sessions/{theirs}/close"),
            r#"{"message":"LISA session ended"}"#.to_owned(),
            403,
        ),
        (
            "POST",
            format!("/v2/sessions/{theirs}/authorize"),
            read(&new_call()),
            404,
        ),
        (
            "POST",
            format!("/v2/sessions/{theirs}/outcomes"),
            outcome,
            404,
        ),
    ] {
        let (status, answer) = call(&router, harness(&f), method, &path, &body).await;
        assert_eq!(status, want, "harness {method} {path}: {answer}");
    }
    // Still open: nothing above closed it.
    let host = kernel.router_on(andromeda_daemon::peer::ListenerKind::Host);
    let (status, seen) = call(&host, 0, "GET", &format!("/v2/sessions/{theirs}"), "").await;
    assert_eq!(status, 200, "the host reads every session: {seen}");
    assert_eq!(seen["session"]["state"], "open");
    let (status, seen) = call(
        &router,
        operator(&f),
        "GET",
        &format!("/v2/sessions/{theirs}"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{seen}");

    // The operator closes an open LISA session.
    let (_, session) = open(&f, &router, "lisa:conv_op").await;
    let id = session["id"].as_str().unwrap().to_owned();
    let (status, closed) = call(
        &router,
        operator(&f),
        "POST",
        &format!("/v2/sessions/{id}/close"),
        r#"{"message":"closed by the operator"}"#,
    )
    .await;
    assert_eq!(status, 200, "{closed}");
    assert_eq!(
        (
            closed["state"].clone(),
            closed["closed_by"].clone(),
            closed["reason"].clone()
        ),
        (json!("closed"), json!("operator"), json!("operator")),
        "{closed}"
    );
    assert!(
        closed["audit_seq"].is_u64(),
        "a new close is audited: {closed}"
    );
    let (_, after) = call(
        &router,
        harness(&f),
        "GET",
        &format!("/v2/sessions/{id}"),
        "",
    )
    .await;
    assert_eq!(after["session"]["state"], "closed", "{after}");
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

/// The gate's `PostToolUse` body (`andromeda gate post`): the outcome of
/// the call the hook's tool name and input digest match.
fn gate_outcome(tool: &str, input_digest: &str) -> String {
    json!({"match": {"tool": tool, "input_digest": input_digest},
        "status": "succeeded", "started_at": "2026-12-14T01:00:00.000Z",
        "finished_at": "2026-12-14T01:00:00.000Z", "output_bytes": 12,
        "output_digest": "c".repeat(64), "error": null, "evidence": []})
    .to_string()
}

/// T03 §4.8: an outcome by `match` is the oldest allowed call with that
/// tool and input digest that has no outcome yet (the order of the hooks;
/// another input digest of the same tool matches nothing); once none is
/// left it is 404, nothing is recorded, and `call.outcome`
/// is audited with `matched: false` and no call. A body with both `call`
/// and `match`, or neither, is 400.
#[tokio::test]
#[allow(clippy::too_many_lines)] // the matches, the misses and what each left behind
async fn outcomes_by_match_take_the_oldest_unreported_call() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    isolated(&kernel);
    let router = kernel.control_router();
    let (_, session) = open(&f, &router, "lisa:conv_m").await;
    let id = session["id"].as_str().unwrap().to_owned();
    let authorize = format!("/v2/sessions/{id}/authorize");
    let outcomes = format!("/v2/sessions/{id}/outcomes");
    let (first, second) = (new_call(), new_call());
    for c in [&first, &second] {
        let (_, allowed) = call(&router, harness(&f), "POST", &authorize, &read(c)).await;
        assert_eq!(allowed["effect"], "allow", "{allowed}");
    }
    // Another tool with the same digest is never matched for `think`.
    let (_, other) = call(
        &router,
        harness(&f),
        "POST",
        &authorize,
        &read(&new_call()).replace("\"think\"", "\"recall\""),
    )
    .await;
    assert_eq!(other["effect"], "allow", "{other}");
    let digest = "f".repeat(64);
    // The same tool with another input digest matches nothing.
    let (status, other_input) = call(
        &router,
        harness(&f),
        "POST",
        &outcomes,
        &gate_outcome("think", &"a".repeat(64)),
    )
    .await;
    assert_eq!(status, 404, "another input: {other_input}");
    for want in [&first, &second] {
        let (status, ack) = call(
            &router,
            harness(&f),
            "POST",
            &outcomes,
            &gate_outcome("think", &digest),
        )
        .await;
        assert_eq!(status, 200, "{ack}");
        assert_eq!(ack["call"], json!(want), "oldest first: {ack}");
        assert_eq!(ack["recorded"], true);
    }
    let (status, none) = call(
        &router,
        harness(&f),
        "POST",
        &outcomes,
        &gate_outcome("think", &digest),
    )
    .await;
    assert_eq!(status, 404, "{none}");
    assert_eq!(
        (none["error"].clone(), none["details"]["reason"].clone()),
        (json!("not_found"), json!("no_match")),
        "{none}"
    );
    let (_, audit) = call(
        &router,
        operator(&f),
        "GET",
        &format!("/v2/audit?kind=call.outcome&session={id}"),
        "",
    )
    .await;
    let records = audit["records"].as_array().unwrap();
    let unmatched: Vec<&Value> = records
        .iter()
        .filter(|r| r["data"]["matched"] == json!(false))
        .collect();
    assert_eq!(unmatched.len(), 2, "{audit}");
    let mut digests: Vec<&str> = unmatched
        .iter()
        .map(|r| r["data"]["input_digest"].as_str().unwrap())
        .collect();
    digests.sort_unstable();
    assert_eq!(digests, ["a".repeat(64), digest.clone()], "{audit}");
    for record in unmatched {
        assert_eq!(record["call"], Value::Null);
        assert_eq!(record["data"]["tool"], "think");
    }
    assert_eq!(
        records.iter().filter(|r| !r["call"].is_null()).count(),
        2,
        "the two matched outcomes are audited with their calls: {audit}"
    );
    // Nothing recorded for the miss: the session holds two outcomes.
    let (_, got) = call(
        &router,
        harness(&f),
        "GET",
        &format!("/v2/sessions/{id}"),
        "",
    )
    .await;
    let reported = got["session"]["recent_calls"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| !c["outcome"].is_null())
        .count();
    assert_eq!(reported, 2, "{got}");

    let both = json!({"call": first, "match": {"tool": "think", "input_digest": digest},
        "status": "succeeded"});
    let neither = json!({"status": "succeeded"});
    let bad_digest = gate_outcome("think", "F");
    for body in [both.to_string(), neither.to_string(), bad_digest] {
        let (status, refused) = call(&router, harness(&f), "POST", &outcomes, &body).await;
        assert_eq!(status, 400, "{body}: {refused}");
    }
    kernel.stop("test").await;
}

/// `run_tests`'s execute with `args` in `cwd`, decided until allowed: the
/// posture asks about an execute, and the operator approves it. The tool
/// is LISA's `bash` unless `tool` names another (its input digest `b…`).
async fn allowed_exec(
    f: &Fixture,
    router: &axum::Router,
    id: &str,
    c: &str,
    args: &[&str],
    cwd: &str,
) -> Value {
    allowed_exec_as(f, router, id, c, args, cwd, None).await
}

async fn allowed_exec_as(
    f: &Fixture,
    router: &axum::Router,
    id: &str,
    c: &str,
    args: &[&str],
    cwd: &str,
    tool: Option<&str>,
) -> Value {
    let mut body: Value = serde_json::from_str(&run_tests(c)).unwrap();
    body["actions"][0]["args"] = json!(args);
    body["actions"][0]["cwd"] = json!(cwd);
    if let Some(tool) = tool {
        body["tool"] = json!(tool);
        body["input_digest"] = json!("b".repeat(64));
    }
    let authorize = format!("/v2/sessions/{id}/authorize");
    let (_, mut decided) = call(router, harness(f), "POST", &authorize, &body.to_string()).await;
    if decided["effect"] == "ask" {
        decide(f, router, decided["approval"].as_str().unwrap(), "approve").await;
        decided = call(router, harness(f), "POST", &authorize, &body.to_string())
            .await
            .1;
    }
    assert_eq!(decided["effect"], "allow", "{decided}");
    body["actions"][0].clone()
}

/// `andromeda lisa-shim`'s claim (`bwrap` path) and the MCP server's.
fn shim_claim(argv: &[&str], cwd: &str, hint: Option<&str>, session: Option<&str>) -> String {
    let mut body = json!({"match": {"exec": {"argv": argv, "cwd": cwd}}});
    if let Some(hint) = hint {
        body["lisa_session_hint"] = json!(hint);
    }
    if let Some(session) = session {
        body["session"] = json!(session);
    }
    body.to_string()
}

fn mcp_claim(tool: &str, input_digest: &str, session: Option<&str>) -> String {
    let mut body = json!({"match": {"tool": format!("mcp__andromeda__{tool}"),
        "input_digest": input_digest}});
    if let Some(session) = session {
        body["session"] = json!(session);
    }
    body.to_string()
}

/// A self-allowed call of an MCP tool (`mcp__andromeda__<tool>`).
fn mcp_call(c: &str, tool: &str, input_digest: &str) -> String {
    json!({"call": c, "tool": format!("mcp__andromeda__{tool}"), "summary": "query",
        "input_digest": input_digest, "actions": [{"kind": "reason"}]})
    .to_string()
}

/// `POST /v2/sessions/claim` as LISA.
async fn claim(f: &Fixture, router: &axum::Router, body: String) -> (u16, Value) {
    call(router, harness(f), "POST", "/v2/sessions/claim", &body).await
}

/// T03 §4.8 `claim`, as the shim sends it: its argv and cwd take the
/// allowed execute (with its `action` and `client_ref`), once; the same
/// argv in another directory names the session with `call: null` and takes
/// nothing; `session` and `lisa_session_hint` filter; an execute allowed
/// for another tool (the MCP server's `andromeda_exec`) is not the shim's
/// to claim (#468 review), only that tool's own form takes it; once the
/// session is closed, neither form answers.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one session's claims, in the order the shim meets them
async fn the_shims_claim_takes_the_allowed_execute_once() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    kernel.origin_check = |_, _, _| None;
    isolated(&kernel);
    sandboxed(&kernel);
    let router = kernel.control_router();
    let (_, session) = open(&f, &router, "lisa:conv_c").await;
    let id = session["id"].as_str().unwrap().to_owned();
    let claim = |body: String| claim(&f, &router, body);
    let exec_call = new_call();
    let action = allowed_exec(&f, &router, &id, &exec_call, &["test"], "/workspace").await;

    // Another directory: the session, no call, nothing taken.
    let (status, elsewhere) = claim(shim_claim(
        &["cargo", "test"],
        "/workspace/app",
        None,
        Some(&id),
    ))
    .await;
    assert_eq!(status, 200, "{elsewhere}");
    assert_eq!(
        (elsewhere["session"].clone(), elsewhere["call"].clone()),
        (json!(id), Value::Null),
        "{elsewhere}"
    );
    assert_eq!(elsewhere["client_ref"], "lisa:conv_c");
    // Filtered out: another session, another conversation's hint.
    let stranger = andromeda_core::SessionId::new().to_string();
    let (status, _) = claim(shim_claim(
        &["cargo", "test"],
        "/workspace",
        None,
        Some(&stranger),
    ))
    .await;
    assert_eq!(status, 404, "only the named session");
    let (status, _) = claim(shim_claim(
        &["cargo", "test"],
        "/workspace",
        Some("conv_x"),
        None,
    ))
    .await;
    assert_eq!(status, 404, "only lisa:<hint>");
    // The hint of its own conversation takes it, with the stored action.
    let (status, claimed) = claim(shim_claim(
        &["cargo", "test"],
        "/workspace",
        Some("conv_c"),
        None,
    ))
    .await;
    assert_eq!(status, 200, "{claimed}");
    assert_eq!(claimed["call"], json!(exec_call), "{claimed}");
    assert_eq!(claimed["session"], json!(id));
    assert_eq!(claimed["client_ref"], "lisa:conv_c");
    assert_eq!(
        claimed["action"], action,
        "the allowed action, byte for byte"
    );
    let (status, again) = claim(shim_claim(
        &["cargo", "test"],
        "/workspace",
        Some("conv_c"),
        None,
    ))
    .await;
    assert_eq!(status, 404, "single use: {again}");
    assert_eq!(
        again["error"], "not_found",
        "the MCP server retries on this code"
    );

    // The same kind of execute, allowed for the MCP server's tool.
    let mcp_exec = new_call();
    let mcp_action = allowed_exec_as(
        &f,
        &router,
        &id,
        &mcp_exec,
        &["check"],
        "/workspace",
        Some("mcp__andromeda__andromeda_exec"),
    )
    .await;
    let (status, refused) = claim(shim_claim(
        &["cargo", "check"],
        "/workspace",
        None,
        Some(&id),
    ))
    .await;
    assert_eq!(status, 404, "not the shim's: {refused}");
    let (status, claimed) = claim(mcp_claim("andromeda_exec", &"b".repeat(64), Some(&id))).await;
    assert_eq!(status, 200, "{claimed}");
    assert_eq!(claimed["call"], json!(mcp_exec), "{claimed}");
    assert_eq!(claimed["action"], mcp_action);

    // Closing the session ends its claims: not even another directory's
    // answer names it then.
    let pending = new_call();
    allowed_exec(&f, &router, &id, &pending, &["build"], "/workspace").await;
    let (status, _) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/close"),
        "",
    )
    .await;
    assert_eq!(status, 200);
    // Also by its session (the hint looks among open sessions only), and
    // another directory first: the exact one would take the call.
    for cwd in ["/workspace/app", "/workspace"] {
        for (hint, only) in [(Some("conv_c"), None), (None, Some(id.as_str()))] {
            let (status, gone) = claim(shim_claim(&["cargo", "build"], cwd, hint, only)).await;
            assert_eq!(status, 404, "{cwd} {hint:?} {only:?}: {gone}");
        }
    }
    kernel.stop("test").await;
}

/// T03 §4.8 `claim`, as the MCP server sends it: its tool and the hook's
/// input digest take its call, once; `session` filters; a call reported
/// since it was allowed is not claimable; a closed session's calls are
/// gone; a body with both forms, neither, an unknown field, a bad digest
/// or an empty argv is 400.
#[tokio::test]
async fn the_mcp_servers_claim_takes_its_call_once() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    isolated(&kernel);
    let router = kernel.control_router();
    let (_, session) = open(&f, &router, "lisa:conv_q").await;
    let id = session["id"].as_str().unwrap().to_owned();
    let claim = |body: String| claim(&f, &router, body);
    let stranger = andromeda_core::SessionId::new().to_string();
    let digest = "d".repeat(64);
    let mcp = new_call();
    let (_, allowed) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/authorize"),
        &mcp_call(&mcp, "andromeda_query", &digest),
    )
    .await;
    assert_eq!(allowed["effect"], "allow", "{allowed}");
    let (status, _) = claim(mcp_claim("andromeda_query", &digest, Some(&stranger))).await;
    assert_eq!(status, 404, "only the named session");
    let (status, _) = claim(mcp_claim("andromeda_exec", &digest, Some(&id))).await;
    assert_eq!(status, 404, "another tool");
    let (status, claimed) = claim(mcp_claim("andromeda_query", &digest, Some(&id))).await;
    assert_eq!(status, 200, "{claimed}");
    assert_eq!(
        (
            claimed["session"].clone(),
            claimed["call"].clone(),
            claimed["action"].clone()
        ),
        (json!(id), json!(mcp), Value::Null),
        "{claimed}"
    );
    let (status, _) = claim(mcp_claim("andromeda_query", &digest, Some(&id))).await;
    assert_eq!(status, 404, "single use");

    // A call already reported is not claimable.
    let reported = new_call();
    let (_, allowed) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/authorize"),
        &mcp_call(&reported, "andromeda_query", &digest),
    )
    .await;
    assert_eq!(allowed["effect"], "allow");
    let (status, _) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/outcomes"),
        &json!({"call": reported, "status": "succeeded"}).to_string(),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = claim(mcp_claim("andromeda_query", &digest, None)).await;
    assert_eq!(status, 404, "reported since it was allowed");

    // Closing the session ends its claims.
    let pending = new_call();
    let (_, allowed) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/authorize"),
        &mcp_call(&pending, "andromeda_query", &digest),
    )
    .await;
    assert_eq!(allowed["effect"], "allow");
    let (status, _) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{id}/close"),
        "",
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = claim(mcp_claim("andromeda_query", &digest, None)).await;
    assert_eq!(status, 404, "a closed session's calls are not claimable");

    // Bodies: both forms, neither, an unknown field, a bad digest.
    for body in [
        json!({"match": {"tool": "t", "input_digest": digest, "exec": {"argv": ["a"], "cwd": "/"}}}),
        json!({"match": {}}),
        json!({"match": {"tool": "t", "input_digest": digest}, "extra": 1}),
        json!({"match": {"exec": {"argv": ["a"], "cwd": "/", "env": {}}}}),
        json!({"match": {"tool": "t", "input_digest": "F"}}),
        json!({"match": {"exec": {"argv": [], "cwd": "/"}}}),
    ] {
        let (status, refused) = claim(body.to_string()).await;
        assert_eq!(status, 400, "{body}: {refused}");
    }
    kernel.stop("test").await;
}

/// The claim table holds at most `CLAIMABLE_CALLS` calls: past it the
/// oldest is forgotten and cannot be claimed; the others still can.
#[tokio::test]
async fn the_claim_table_is_bounded() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    isolated(&kernel);
    let router = kernel.control_router();
    let (_, session) = open(&f, &router, "lisa:conv_b").await;
    let id = session["id"].as_str().unwrap().to_owned();
    let cap = andromeda_runtime::sessions::CLAIMABLE_CALLS;
    let digest = |i: usize| format!("{i:064x}");
    for i in 0..=cap {
        let (_, allowed) = call(
            &router,
            harness(&f),
            "POST",
            &format!("/v2/sessions/{id}/authorize"),
            &mcp_call(&new_call(), "andromeda_query", &digest(i)),
        )
        .await;
        assert_eq!(allowed["effect"], "allow", "{i}: {allowed}");
    }
    for (i, want) in [(0, 404), (1, 200), (cap, 200)] {
        let (status, answer) = call(
            &router,
            harness(&f),
            "POST",
            "/v2/sessions/claim",
            &mcp_claim("andromeda_query", &digest(i), Some(&id)),
        )
        .await;
        assert_eq!(status, want, "call {i}: {answer}");
    }
    kernel.stop("test").await;
}

/// T03 §10 item 4: `GET /v2/sessions` lists the open sessions, oldest
/// first, each as `{id, origin, created_at, mode, tainted, parent,
/// generation, expires_at}`, to the operator and the host; a closed
/// session is not listed; a query is 400.
#[tokio::test]
async fn the_list_shows_the_open_sessions() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let (_, plain) = open(&f, &router, "lisa:conv_l1").await;
    let (_, tainted) = open(&f, &router, "lisa:conv_l2").await;
    let (_, gone) = open(&f, &router, "lisa:conv_l3").await;
    let taint = json!({"sources": [{"kind": "web", "reference": "https://example.com/a"}]});
    let (status, _) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{}/taint", tainted["id"].as_str().unwrap()),
        &taint.to_string(),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = call(
        &router,
        harness(&f),
        "POST",
        &format!("/v2/sessions/{}/close", gone["id"].as_str().unwrap()),
        "",
    )
    .await;
    assert_eq!(status, 200);
    let theirs = kernels_session(&kernel).await;
    let host = kernel.router_on(andromeda_daemon::peer::ListenerKind::Host);
    let (status, listed) = call(&router, operator(&f), "GET", "/v2/sessions", "").await;
    assert_eq!(status, 200, "{listed}");
    let (status, by_host) = call(&host, 0, "GET", "/v2/sessions", "").await;
    assert_eq!(status, 200, "{by_host}");
    assert_eq!(by_host, listed, "the host sees the same list");
    let sessions = listed["sessions"].as_array().unwrap();
    let ids: Vec<&str> = sessions.iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert!(
        !ids.contains(&gone["id"].as_str().unwrap()),
        "closed: {listed}"
    );
    for want in [&plain["id"], &tainted["id"]] {
        assert!(ids.contains(&want.as_str().unwrap()), "{listed}");
    }
    assert!(ids.contains(&theirs.as_str()), "every creator's: {listed}");
    let created: Vec<&str> = sessions
        .iter()
        .map(|s| s["created_at"].as_str().unwrap())
        .collect();
    assert!(
        created.windows(2).all(|w| w[0] <= w[1]),
        "oldest first: {listed}"
    );
    for entry in sessions {
        let mut keys: Vec<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "created_at",
                "expires_at",
                "generation",
                "id",
                "mode",
                "origin",
                "parent",
                "tainted"
            ],
            "{entry}"
        );
        assert!(entry["generation"].is_u64(), "{entry}");
        let want = entry["id"] == tainted["id"];
        assert_eq!(entry["tainted"], json!(want), "{entry}");
    }
    let lisa = sessions.iter().find(|s| s["id"] == plain["id"]).unwrap();
    assert_eq!(lisa["origin"], json!({"origin": "interactive"}));
    assert_eq!(lisa["parent"], Value::Null);
    assert_eq!(lisa["mode"], plain["mode"]);
    assert_eq!(lisa["expires_at"], plain["expires_at"]);
    let (status, _) = call(&router, operator(&f), "GET", "/v2/sessions?state=all", "").await;
    assert_eq!(status, 400, "no query");
    kernel.stop("test").await;
}
