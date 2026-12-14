#![cfg(unix)]
//! T04-3: endpoint table, access control, rate limits and body limits.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use andromeda_core::Principal;
use andromeda_daemon::accounts::{self, AccountDb, Group, User};
use andromeda_daemon::config::Accounts;
use andromeda_daemon::endpoints::{
    self, API_VERSION_HEADER, BodyLimit, ENDPOINTS, Guard, RateLimiter, SECRET_BODY_BYTES,
    StoppedBehaviour,
};
use andromeda_daemon::listen::{Caller, Identifier, UdsPeer};
use andromeda_daemon::peer::{ListenerKind, PeerCred};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use axum::routing::{MethodRouter, on};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CONVENTIONS: &str = include_str!("../../../docs/v0.2/dev/00-conventions.md");
const T04: &str = include_str!("../../../docs/v0.2/dev/T04-daemon.md");

const ROOT: u32 = 0;
const KERNEL: u32 = 950;
const HARNESS: u32 = 951;
const TOOL: u32 = 1000;
const ALICE: u32 = 1001;
const STRANGER: u32 = 1003;

fn principal(word: &str) -> Principal {
    serde_json::from_value(json!(word)).unwrap_or_else(|_| panic!("unknown principal {word}"))
}

/// Parse the 00 §4.3 registry: (method or "*", path) → principals.
fn documented() -> BTreeMap<(String, String), BTreeSet<String>> {
    let section = CONVENTIONS
        .split("### 4.3 端点注册表")
        .nth(1)
        .unwrap()
        .split("补充约定")
        .next()
        .unwrap();
    let all = ["operator", "host", "harness", "tool", "kernel", "viewer"];
    let mut rows = BTreeMap::new();
    let mut previous = BTreeSet::new();
    for line in section
        .lines()
        .filter(|l| l.starts_with("| ") && l.contains('`'))
    {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let (methods, paths, who) = (cells[1], cells[2], cells[3]);
        let mut principals = BTreeSet::new();
        for token in who.split('、') {
            let token = token.trim();
            let word = token.split('（').next().unwrap().trim();
            match word {
                "全部" if token.contains("tool 除外") => {
                    principals.extend(
                        all.iter()
                            .filter(|p| **p != "tool")
                            .map(|p| (*p).to_owned()),
                    );
                }
                "全部" => principals.extend(all.iter().map(|p| (*p).to_owned())),
                "同上" => principals.extend(previous.iter().cloned()),
                // The proposer of a change is the harness or an operator (00 §2.3).
                "提出者" => principals.extend(["harness".to_owned(), "operator".to_owned()]),
                other => {
                    principal(other);
                    principals.insert(other.to_owned());
                }
            }
        }
        previous.clone_from(&principals);
        let mut expanded = Vec::new();
        for raw in paths.split('、') {
            let path = raw.trim().trim_matches('`');
            if path == "/v1/tasks…" {
                expanded.extend(
                    [
                        "/v1/tasks",
                        "/v1/tasks/{task_id}",
                        "/v1/tasks/{task_id}/capabilities",
                        "/v1/tasks/{task_id}/outcomes",
                        "/v1/tasks/{task_id}/evaluate",
                        "/v1/tasks/{task_id}/transition",
                    ]
                    .map(str::to_owned),
                );
            } else if path.starts_with("/v") {
                expanded.push(path.to_owned());
            } else {
                // "`/unpin`" continues the previous path's parent.
                let last: &String = expanded.last().unwrap();
                let parent = &last[..last.rfind('/').unwrap()];
                expanded.push(format!("{parent}{path}"));
            }
        }
        for method in methods.split('、') {
            for path in &expanded {
                let key = (method.trim().to_owned(), path.clone());
                assert!(
                    rows.insert(key.clone(), principals.clone()).is_none(),
                    "{key:?} twice"
                );
            }
        }
    }
    rows
}

#[test]
fn the_table_matches_the_conventions_registry_row_by_row() {
    let documented = documented();
    assert!(documented.len() >= 50, "parsed {} rows", documented.len());
    let actual: BTreeMap<(String, String), BTreeSet<String>> = ENDPOINTS
        .iter()
        .map(|e| {
            let method = e.method().map_or("*".to_owned(), |m| m.to_string());
            let who = e
                .principals()
                .iter()
                .map(|p| {
                    serde_json::to_value(p)
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect();
            ((method, e.path().to_owned()), who)
        })
        .collect();
    assert_eq!(actual.len(), ENDPOINTS.len(), "duplicate entries");
    assert_eq!(actual, documented);
}

#[test]
fn only_the_documented_endpoints_stay_open_during_an_emergency_stop() {
    assert!(T04.contains(
        "紧急停止期间仍然放行的端点：全部 GET、`/v2/stop-all`（再次停止返回当前状态）、`/v2/resume`、`/v2/secrets` 的全部方法、`/v2/generations/rollback`、"
    ));
    let open_writes: BTreeSet<_> = ENDPOINTS
        .iter()
        .filter(|e| e.when_stopped() == StoppedBehaviour::Allow && e.method() != Some(Method::GET))
        .map(|e| (e.method().unwrap().to_string(), e.path()))
        .collect();
    let expected: BTreeSet<_> = [
        ("POST", "/v2/stop-all"),
        ("POST", "/v2/resume"),
        ("PUT", "/v2/secrets/{name}"),
        ("DELETE", "/v2/secrets/{name}"),
        ("POST", "/v2/secrets/load"),
        ("POST", "/v2/generations/rollback"),
        ("POST", "/v2/approvals/{id}/decide"),
        ("POST", "/v2/approvals/{id}/cancel"),
        ("POST", "/v2/sessions/{id}/close"),
        ("POST", "/v2/audit/export"),
    ]
    .into_iter()
    .map(|(m, p)| (m.to_owned(), p))
    .collect();
    assert_eq!(open_writes, expected);
    for e in ENDPOINTS {
        if e.method() == Some(Method::GET) {
            assert_eq!(e.when_stopped(), StoppedBehaviour::Allow, "{}", e.path());
            assert_eq!(e.body_limit(), BodyLimit::None, "{}", e.path());
        }
    }
}

#[test]
fn bodies_get_the_limit_of_their_kind() {
    let limit = |m: Method, p| endpoints::endpoint(Some(&m), p).body_limit();
    assert_eq!(limit(Method::POST, "/v2/changes"), BodyLimit::Change);
    for (m, p) in [
        (Method::PUT, "/v2/secrets/{name}"),
        (Method::DELETE, "/v2/secrets/{name}"),
        (Method::POST, "/v2/secrets/load"),
    ] {
        assert_eq!(limit(m, p), BodyLimit::Secret);
    }
    assert_eq!(
        limit(Method::POST, "/v2/sessions/{id}/authorize"),
        BodyLimit::Default
    );
    assert_eq!(SECRET_BODY_BYTES, 16 * 1024);
}

#[test]
#[should_panic(expected = "is not in the endpoint table")]
fn an_unlisted_route_cannot_be_registered() {
    let _ = endpoints::endpoint(Some(&Method::GET), "/v2/debug");
}

#[derive(Clone)]
struct Db;
impl AccountDb for Db {
    fn users(&self) -> std::io::Result<Vec<User>> {
        Ok([
            ("root", ROOT),
            ("andromeda", KERNEL),
            ("lisa", HARNESS),
            ("agent", TOOL),
            ("alice", ALICE),
            ("mallory", STRANGER),
        ]
        .map(|(n, u)| User {
            name: n.into(),
            uid: u,
            gid: u,
        })
        .into())
    }
    fn groups(&self) -> std::io::Result<Vec<Group>> {
        Ok(vec![
            Group {
                name: "andromeda-operators".into(),
                gid: 952,
                members: vec!["alice".into()],
            },
            Group {
                name: "andromeda-ws".into(),
                gid: 953,
                members: vec![],
            },
        ])
    }
}

struct Fixture {
    router: axum::Router,
    stopped: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
}

/// Every table entry gets a handler that counts calls and echoes its body length.
fn fixture() -> Fixture {
    fixture_with(RateLimiter::default())
}

fn fixture_with(rate: RateLimiter) -> Fixture {
    fixture_on(ListenerKind::Control, rate, (1024, 4096))
}

fn fixture_on(listener: ListenerKind, rate: RateLimiter, limits: (u64, u64)) -> Fixture {
    let accounts = accounts::resolve(&Accounts::default(), Box::new(Db)).unwrap();
    let identifier = Arc::new(Identifier {
        listener,
        accounts: Arc::new(accounts),
    });
    let stopped = Arc::new(AtomicBool::new(false));
    let mut guard = Guard::new(Arc::clone(&stopped), limits.0, limits.1);
    guard.rate = rate;
    let guard = Arc::new(guard);
    let calls = Arc::new(AtomicUsize::new(0));
    let routes = ENDPOINTS
        .iter()
        .map(|e| {
            let calls = Arc::clone(&calls);
            let handler = move |body: axum::body::Bytes| async move {
                calls.fetch_add(1, Ordering::SeqCst);
                axum::Json(json!({"bytes": body.len()}))
            };
            let filter = match e.method() {
                None => axum::routing::MethodFilter::GET.or(axum::routing::MethodFilter::POST),
                Some(m) => axum::routing::MethodFilter::try_from(m).unwrap(),
            };
            let route: MethodRouter = if e.path() == "/v2/whoami" {
                axum::routing::get(endpoints::whoami)
            } else {
                on(filter, handler)
            };
            (e, route)
        })
        .collect();
    Fixture {
        router: endpoints::router(routes, identifier, &guard),
        stopped,
        calls,
    }
}

async fn send(
    f: &Fixture,
    uid: Option<u32>,
    method: Method,
    path: &str,
    body: Body,
) -> (StatusCode, Option<String>, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .body(body)
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(UdsPeer(uid.map(|uid| PeerCred {
            uid,
            gid: uid,
            pid: None,
            pid_start: None,
        }))));
    let response = f.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let version = response
        .headers()
        .get(API_VERSION_HEADER)
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        version,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn concrete(path: &str) -> String {
    path.replace("{id}", "7979a783-3202-4c37-81e0-5504bb5f6049")
        .replace("{task_id}", "7979a783-3202-4c37-81e0-5504bb5f6049")
        .replace("{name}", "anthropic_api_key")
        .replace("{n}", "3")
        .replace("{a}", "2")
        .replace("{b}", "3")
}

#[tokio::test]
async fn each_principal_reaches_exactly_its_endpoints() {
    let roomy = endpoints::Bucket {
        rate: 1.0,
        burst: 1000.0,
    };
    let f = fixture_with(RateLimiter::with_buckets(roomy, roomy));
    for (uid, who) in [
        (ROOT, Principal::Operator),
        (ALICE, Principal::Operator),
        (HARNESS, Principal::Harness),
        (TOOL, Principal::Tool),
        (KERNEL, Principal::Kernel),
    ] {
        for e in ENDPOINTS {
            let method = e.method().unwrap_or(Method::GET);
            let before = f.calls.load(Ordering::SeqCst);
            let (status, version, body) = send(
                &f,
                Some(uid),
                method.clone(),
                &concrete(e.path()),
                Body::empty(),
            )
            .await;
            assert_eq!(version.as_deref(), Some("2"));
            let reached = f.calls.load(Ordering::SeqCst) > before || e.path() == "/v2/whoami";
            if e.allows(who) {
                assert_eq!(status, StatusCode::OK, "{who:?} {method} {}", e.path());
                assert!(reached);
            } else {
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{who:?} {method} {}",
                    e.path()
                );
                assert_eq!(body["error"], "forbidden");
                assert_eq!(f.calls.load(Ordering::SeqCst), before, "handler ran");
            }
        }
    }
}

#[tokio::test]
async fn the_tool_cannot_approve_touch_secrets_roll_back_or_stop() {
    let f = fixture();
    for (method, path) in [
        (Method::POST, "/v2/approvals/{id}/decide"),
        (Method::POST, "/v2/approvals/{id}/signed-decide"),
        (Method::POST, "/v2/approvals/{id}/cancel"),
        (Method::GET, "/v2/secrets"),
        (Method::PUT, "/v2/secrets/{name}"),
        (Method::DELETE, "/v2/secrets/{name}"),
        (Method::POST, "/v2/secrets/load"),
        (Method::POST, "/v2/generations/rollback"),
        (Method::POST, "/v2/stop-all"),
        (Method::POST, "/v2/resume"),
        (Method::POST, "/v2/sessions"),
        (Method::POST, "/v2/exec"),
        (Method::POST, "/v2/changes"),
        (Method::GET, "/v2/audit"),
        (Method::GET, "/v2/generations"),
        (Method::POST, "/v1/tasks"),
    ] {
        let (status, _, body) = send(
            &f,
            Some(TOOL),
            method.clone(),
            &concrete(path),
            Body::from("{}"),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("forbidden")),
            "{method} {path}"
        );
    }
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    for path in ["/v2/health", "/v2/whoami", "/v2/posture"] {
        assert_eq!(
            send(&f, Some(TOOL), Method::GET, path, Body::empty())
                .await
                .0,
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn unidentified_callers_get_401_before_any_route() {
    let f = fixture();
    for (uid, path) in [
        (None, "/v2/health"),
        (Some(STRANGER), "/v2/health"),
        (Some(STRANGER), "/v2/no-such-path"),
        (Some(4242), "/v2/stop-all"),
    ] {
        let (status, version, body) = send(&f, uid, Method::GET, path, Body::empty()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(version.as_deref(), Some("2"));
        assert_eq!(body["error"], "principal_unknown");
    }
    let (status, version, _) = send(
        &f,
        Some(ROOT),
        Method::GET,
        "/v2/no-such-path",
        Body::empty(),
    )
    .await;
    assert_eq!(
        (status, version.as_deref()),
        (StatusCode::NOT_FOUND, Some("2"))
    );
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_emergency_stop_rejects_writes_after_the_principal_check() {
    let f = fixture();
    f.stopped.store(true, Ordering::SeqCst);
    let (status, _, body) = send(
        &f,
        Some(HARNESS),
        Method::POST,
        "/v2/sessions",
        Body::empty(),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("stopped"))
    );
    // Forbidden callers learn nothing about the stop.
    let (status, _, _) = send(&f, Some(TOOL), Method::POST, "/v2/stop-all", Body::empty()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    for (uid, method, path) in [
        (HARNESS, Method::GET, "/v2/sessions/{id}"),
        (HARNESS, Method::POST, "/v2/sessions/{id}/close"),
        (ROOT, Method::POST, "/v2/resume"),
        (ROOT, Method::PUT, "/v2/secrets/{name}"),
        (ROOT, Method::POST, "/v2/approvals/{id}/decide"),
        (ROOT, Method::GET, "/v1/tasks"),
    ] {
        let (status, _, _) = send(
            &f,
            Some(uid),
            method.clone(),
            &concrete(path),
            Body::empty(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{method} {path}");
    }
    let (status, _, _) = send(&f, Some(ROOT), Method::POST, "/v1/tasks", Body::empty()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    f.stopped.store(false, Ordering::SeqCst);
    let (status, _, _) = send(
        &f,
        Some(HARNESS),
        Method::POST,
        "/v2/sessions",
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn bodies_over_the_limit_never_reach_the_handler() {
    let f = fixture();
    let ok = send(
        &f,
        Some(HARNESS),
        Method::POST,
        "/v2/sessions",
        Body::from(vec![b'x'; 1024]),
    )
    .await;
    assert_eq!((ok.0, ok.2["bytes"].as_u64()), (StatusCode::OK, Some(1024)));
    let calls = f.calls.load(Ordering::SeqCst);

    // A declared length over the limit is refused before the body is read.
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/v2/sessions")
        .header("content-length", "1048576")
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(UdsPeer(Some(PeerCred {
            uid: HARNESS,
            gid: HARNESS,
            pid: None,
            pid_start: None,
        }))));
    let response = f.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        body["details"],
        json!({"reason": "body_too_large", "limit_bytes": 1024})
    );
    // Without a declared length the body is counted while it is read.
    let counted = send(
        &f,
        Some(HARNESS),
        Method::POST,
        "/v2/sessions",
        Body::from(vec![b'x'; 1025]),
    )
    .await;
    assert_eq!(counted.0, StatusCode::BAD_REQUEST);
    assert_eq!(counted.2["details"]["reason"], "body_too_large");
    // Change bodies get their own limit, secrets theirs, and GET none at all.
    let change = send(
        &f,
        Some(HARNESS),
        Method::POST,
        "/v2/changes",
        Body::from(vec![b'x'; 4096]),
    )
    .await;
    assert_eq!(change.0, StatusCode::OK);
    let change = send(
        &f,
        Some(HARNESS),
        Method::POST,
        "/v2/changes",
        Body::from(vec![b'x'; 4097]),
    )
    .await;
    assert_eq!(change.0, StatusCode::BAD_REQUEST);
    let secret = send(
        &f,
        Some(ROOT),
        Method::PUT,
        &concrete("/v2/secrets/{name}"),
        Body::from(vec![b'k'; 16 * 1024]),
    )
    .await;
    assert_eq!(secret.0, StatusCode::OK);
    let secret = send(
        &f,
        Some(ROOT),
        Method::PUT,
        &concrete("/v2/secrets/{name}"),
        Body::from(vec![b'k'; 16 * 1024 + 1]),
    )
    .await;
    assert_eq!(secret.0, StatusCode::BAD_REQUEST);
    let get = send(&f, Some(ROOT), Method::GET, "/v2/sessions", Body::from("x")).await;
    assert_eq!(get.0, StatusCode::BAD_REQUEST);
    assert_eq!(f.calls.load(Ordering::SeqCst), calls + 2);
}

#[tokio::test]
async fn whoami_reports_the_identified_caller() {
    let f = fixture();
    let (status, _, body) = send(&f, Some(ROOT), Method::GET, "/v2/whoami", Body::empty()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"principal": "operator", "uid": 0, "listener": "control"})
    );
    let (_, _, body) = send(&f, Some(TOOL), Method::GET, "/v2/whoami", Body::empty()).await;
    assert_eq!(
        body,
        json!({"principal": "tool", "uid": 1000, "listener": "control"})
    );
}

#[tokio::test]
async fn the_tool_is_rate_limited_separately_and_more_tightly() {
    // No refill, so the count does not depend on how fast the runner is.
    let frozen = |burst| endpoints::Bucket { rate: 0.0, burst };
    let f = fixture_with(RateLimiter::with_buckets(frozen(400.0), frozen(40.0)));
    let mut tool_ok = 0;
    for _ in 0..60 {
        if send(&f, Some(TOOL), Method::GET, "/v2/health", Body::empty())
            .await
            .0
            == StatusCode::OK
        {
            tool_ok += 1;
        }
    }
    assert_eq!(tool_ok, 40);
    let (status, _, body) = send(&f, Some(TOOL), Method::GET, "/v2/health", Body::empty()).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("limit_exceeded"))
    );
    // The harness has its own, larger bucket.
    for _ in 0..100 {
        assert_eq!(
            send(&f, Some(HARNESS), Method::GET, "/v2/health", Body::empty())
                .await
                .0,
            StatusCode::OK
        );
    }
}

#[test]
fn buckets_refill_at_their_rate_and_cap_at_their_burst() {
    let limiter = RateLimiter::default();
    let caller = |principal, uid| Caller {
        principal,
        uid: Some(uid),
        listener: ListenerKind::Control,
        pid: None,
        pid_start: None,
    };
    let tool = caller(Principal::Tool, TOOL);
    let t0 = Instant::now();
    assert_eq!((0..100).filter(|_| limiter.admit_at(&tool, t0)).count(), 40);
    assert!(!limiter.admit_at(&tool, t0 + Duration::from_millis(40)));
    assert!(limiter.admit_at(&tool, t0 + Duration::from_millis(55)));
    let later = t0 + Duration::from_secs(3600);
    assert_eq!(
        (0..100).filter(|_| limiter.admit_at(&tool, later)).count(),
        40
    );
    let operator = caller(Principal::Operator, ALICE);
    assert_eq!(
        (0..1000)
            .filter(|_| limiter.admit_at(&operator, t0))
            .count(),
        400
    );
    // Separate UIDs of the same principal do not share a bucket.
    let root = caller(Principal::Operator, ROOT);
    assert!(limiter.admit_at(&root, t0));
}

/// Coordinator, 2026-12-06: a row open to `viewer` without a registered
/// redactor answers it 403, whatever the table says; with one, it is
/// served. Every registered redactor names a GET row that admits `viewer`.
#[tokio::test]
async fn a_viewer_row_without_a_redactor_answers_403() {
    let f = fixture_on(ListenerKind::Viewer, RateLimiter::default(), (1024, 4096));
    // `/v2/services` admits viewer in 00 §4.3 but has no redactor yet.
    let services = ENDPOINTS
        .iter()
        .find(|e| e.path() == "/v2/services")
        .unwrap();
    assert!(services.allows(Principal::Viewer) && !services.viewer_redacted());
    let (status, _, body) = send(&f, None, Method::GET, "/v2/services", Body::empty()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        body["message"],
        "this endpoint has no view for the viewer principal"
    );
    let (status, _, _) = send(&f, None, Method::GET, "/v2/health", Body::empty()).await;
    assert_eq!(status, StatusCode::OK);
    // The operator still reaches it.
    let operator = fixture();
    let (status, _, _) = send(
        &operator,
        Some(ALICE),
        Method::GET,
        "/v2/services",
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for (path, _) in endpoints::VIEWER_REDACTORS {
        let row = ENDPOINTS.iter().find(|e| e.path() == *path);
        assert!(
            row.is_some_and(|e| e.allows(Principal::Viewer) && e.method() == Some(Method::GET)),
            "{path}"
        );
    }
}

#[test]
fn only_get_rows_admit_the_viewer() {
    for e in ENDPOINTS {
        if e.allows(Principal::Viewer) {
            assert_eq!(e.method(), Some(Method::GET), "{}", e.path());
        }
    }
}

#[tokio::test]
async fn viewer_and_host_listeners_reach_exactly_their_endpoints() {
    let roomy = endpoints::Bucket {
        rate: 1.0,
        burst: 1000.0,
    };
    for (listener, who) in [
        (ListenerKind::Viewer, Principal::Viewer),
        (ListenerKind::Host, Principal::Host),
    ] {
        let f = fixture_on(
            listener,
            RateLimiter::with_buckets(roomy, roomy),
            (1024, 4096),
        );
        for e in ENDPOINTS {
            let method = e.method().unwrap_or(Method::GET);
            let (status, _, _) = send(
                &f,
                Some(STRANGER),
                method.clone(),
                &concrete(e.path()),
                Body::empty(),
            )
            .await;
            // Viewer only where a handler redacts for it (coordinator,
            // 2026-12-06).
            let expected = if e.allows(who)
                && (listener != ListenerKind::Viewer || method == Method::GET)
                && (who != Principal::Viewer || e.viewer_redacted())
            {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            assert_eq!(status, expected, "{who:?} {method} {}", e.path());
        }
        // HEAD on a GET row is served; anything unsafe on the viewer listener is not.
        assert_eq!(
            send(&f, None, Method::HEAD, "/v2/health", Body::empty())
                .await
                .0,
            StatusCode::OK
        );
    }
    let viewer = fixture_on(ListenerKind::Viewer, RateLimiter::default(), (1024, 4096));
    let (status, _, body) = send(&viewer, None, Method::POST, "/v1/tasks", Body::empty()).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("forbidden"))
    );
}

#[tokio::test]
async fn unknown_paths_and_methods_get_the_same_json_404_for_everyone() {
    let f = fixture();
    for (uid, method, path) in [
        (ROOT, Method::GET, "/v2/nope"),
        (HARNESS, Method::GET, "/v2/nope"),
        (ROOT, Method::DELETE, "/v2/sessions"),
        (HARNESS, Method::DELETE, "/v2/sessions"),
        (ROOT, Method::GET, "/v2/sessions/claim"),
        (HARNESS, Method::GET, "/v2/sessions/claim"),
        (ROOT, Method::PATCH, "/v2/health"),
    ] {
        let (status, version, body) =
            send(&f, Some(uid), method.clone(), path, Body::empty()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uid} {method} {path}");
        assert_eq!(version.as_deref(), Some("2"));
        assert_eq!(
            body,
            json!({"error": "not_found", "message": "no endpoint for this method and path"})
        );
    }
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_handler_cannot_widen_its_row_to_other_methods() {
    let accounts = accounts::resolve(&Accounts::default(), Box::new(Db)).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = {
        let calls = Arc::clone(&calls);
        move || async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "ok"
        }
    };
    // The GET /v2/changes row, registered with a handler that also takes POST.
    let row = endpoints::endpoint(Some(&Method::GET), "/v2/changes");
    let guard = Arc::new(Guard::new(Arc::new(AtomicBool::new(false)), 1024, 4096));
    let router = endpoints::router(
        vec![(row, axum::routing::get(counted.clone()).post(counted))],
        Arc::new(Identifier {
            listener: ListenerKind::Control,
            accounts: Arc::new(accounts),
        }),
        &guard,
    );
    let f = Fixture {
        router,
        stopped: Arc::new(AtomicBool::new(false)),
        calls: Arc::clone(&calls),
    };
    assert_eq!(
        send(&f, Some(HARNESS), Method::GET, "/v2/changes", Body::empty())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let (status, _, _) = send(
        &f,
        Some(HARNESS),
        Method::POST,
        "/v2/changes",
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn factory_body_limits_apply_instead_of_the_framework_default() {
    let f = fixture_on(
        ListenerKind::Control,
        RateLimiter::default(),
        (1_048_576, 8_388_608),
    );
    let change = |n: usize| Body::from(vec![b'x'; n]);
    let (status, _, body) = send(
        &f,
        Some(HARNESS),
        Method::POST,
        "/v2/changes",
        change(3 << 20),
    )
    .await;
    assert_eq!(
        (status, body["bytes"].as_u64()),
        (StatusCode::OK, Some(3 << 20))
    );
    assert_eq!(
        send(
            &f,
            Some(HARNESS),
            Method::POST,
            "/v2/changes",
            change(8 << 20)
        )
        .await
        .0,
        StatusCode::OK
    );
    let (status, _, body) = send(
        &f,
        Some(HARNESS),
        Method::POST,
        "/v2/changes",
        change((8 << 20) + 1),
    )
    .await;
    assert_eq!(
        (status, body["details"]["reason"].as_str()),
        (StatusCode::BAD_REQUEST, Some("body_too_large"))
    );
    let (status, _, _) = send(
        &f,
        Some(HARNESS),
        Method::POST,
        "/v2/sessions",
        change((1 << 20) + 1),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn head_requests_stay_open_during_a_stop() {
    let f = fixture();
    f.stopped.store(true, Ordering::SeqCst);
    for path in ["/v1/tasks", "/v2/health", "/v2/sessions"] {
        let (status, _, _) = send(&f, Some(ROOT), Method::HEAD, path, Body::empty()).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
}

/// T04-5: the v0.1 task API on the endpoint table. Operator and harness
/// reach it with the v1 wire unchanged and the stored `actor` names the
/// real principal (`"<principal>/<actor>"`, T03 §4.6); the tool, the
/// kernel and strangers are refused before any handler; methods v1 never
/// had get the table's 404.
#[tokio::test]
async fn the_v1_task_api_answers_on_the_endpoint_table() {
    use andromeda_core::{ActionPlan, Intent, TaskId};
    use andromeda_runtime::{CapabilityAdmission, FileTaskStore, TaskService};

    let tmp = tempfile::tempdir().unwrap();
    let service = TaskService::new(
        FileTaskStore::open(tmp.path().join("tasks")).unwrap(),
        andromeda_policy::PolicyEngine::default(),
        CapabilityAdmission::unsigned_for_development(),
    );
    let routes = andromeda_daemon::task_routes(Arc::new(service));
    let entries = ENDPOINTS
        .iter()
        .filter_map(|e| {
            let (_, r) = routes.iter().find(|(p, _)| *p == e.path())?;
            Some((e, r.clone()))
        })
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 6);
    let accounts = accounts::resolve(&Accounts::default(), Box::new(Db)).unwrap();
    let identifier = Arc::new(Identifier {
        listener: ListenerKind::Control,
        accounts: Arc::new(accounts),
    });
    let guard = Arc::new(Guard::new(
        Arc::new(AtomicBool::new(false)),
        1 << 20,
        1 << 20,
    ));
    let f = Fixture {
        router: endpoints::router(entries, identifier, &guard),
        stopped: Arc::new(AtomicBool::new(false)),
        calls: Arc::new(AtomicUsize::new(0)),
    };

    let task_id = TaskId::new();
    let plan = ActionPlan {
        schema_version: ActionPlan::CURRENT_SCHEMA_VERSION,
        task_id,
        intent: Intent::new("Inspect", "test"),
        actions: vec![],
    };
    let body = json!({"plan": plan, "capabilities": [], "actor": "runner"}).to_string();
    let (status, _, created) = send_json(&f, ALICE, "/v1/tasks", &body).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["plan"]["task_id"], json!(task_id));
    let (status, _, task) = send(
        &f,
        Some(HARNESS),
        Method::GET,
        &format!("/v1/tasks/{task_id}"),
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["events"][0]["actor"], "operator/runner");
    let (status, _, list) = send(&f, Some(HARNESS), Method::GET, "/v1/tasks", Body::empty()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["tasks"].as_array().map(Vec::len), Some(1), "{list}");
    for uid in [TOOL, KERNEL, STRANGER] {
        let (status, _, err) = send_json(&f, uid, "/v1/tasks", &body).await;
        assert!(
            matches!(status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
            "{uid}: {status} {err}"
        );
    }
    let (status, _, err) = send(&f, Some(ALICE), Method::DELETE, "/v1/tasks", Body::empty()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(err["error"], "not_found");
}

async fn send_json(
    f: &Fixture,
    uid: u32,
    path: &str,
    body: &str,
) -> (StatusCode, Option<String>, Value) {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(UdsPeer(Some(PeerCred {
            uid,
            gid: uid,
            pid: None,
            pid_start: None,
        }))));
    let response = f.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        None,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
