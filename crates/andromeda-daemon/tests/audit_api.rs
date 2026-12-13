#![cfg(unix)]
//! `GET /v2/audit` and `POST /v2/audit/export` (T03 §4.8) as routed by
//! `andromedad`. The query, scope, pages, long poll and export format are
//! `andromeda_runtime::audit_wire` and `audit_export`'s, tested there;
//! here: both routes are mounted, an operator's query is answered while
//! the harness waits for the session service, the export streams and is
//! recorded, and the table keeps other principals out.

#[macro_use]
mod support;

use std::sync::atomic::Ordering;

use serde_json::Value;
use support::{Fixture, call};

/// One request; status, content type and the raw body.
async fn raw(
    router: &axum::Router,
    uid: u32,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, String, String) {
    use axum::extract::ConnectInfo;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_owned()))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(andromeda_daemon::listen::UdsPeer(Some(
            andromeda_daemon::peer::PeerCred {
                uid,
                gid: uid,
                pid: None,
                pid_start: None,
            },
        ))));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let kind = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, kind, String::from_utf8_lossy(&bytes).into_owned())
}

/// T03 §4.8: an operator's query is answered, newest first with the tail.
/// The harness reads only the audit of a session it created (the session
/// service `Booted` now holds checks that): without `session=` or with any
/// other session it gets the same 403, never a hint that it exists.
#[tokio::test]
async fn operators_query_and_the_harness_reads_only_its_sessions() {
    use andromeda_core::{Principal, SessionOrigin};
    use andromeda_runtime::sessions::CreateSession;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    assert!(kernel.session_service.is_some());
    let router = kernel.control_router();
    let (status, body) = call(&router, f.me + 3, "GET", "/v2/audit?limit=2", "").await;
    assert_eq!(status, 200, "{body}");
    let records = body["records"].as_array().unwrap();
    assert!(!records.is_empty() && records.len() <= 2, "{body}");
    assert_eq!(records[0]["seq"], body["tail_seq"], "newest first");
    let (status, body) = call(
        &router,
        f.me + 3,
        "GET",
        "/v2/audit?kind=daemon.*&limit=1",
        "",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body["records"][0]["kind"]
            .as_str()
            .unwrap()
            .starts_with("daemon.")
    );
    let lisa = f.me + 1;
    let (status, body) = call(&router, lisa, "GET", "/v2/audit", "").await;
    assert_eq!(
        (status, body["error"].as_str()),
        (403, Some("forbidden")),
        "{body}"
    );
    let unknown = andromeda_core::SessionId::default();
    let (status, body) = call(
        &router,
        lisa,
        "GET",
        &format!("/v2/audit?session={unknown}"),
        "",
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (403, Some("forbidden")),
        "{body}"
    );
    assert!(body.get("records").is_none());
    let created = kernel
        .session_service
        .clone()
        .unwrap()
        .create(
            Principal::Harness,
            CreateSession {
                origin: SessionOrigin::Interactive,
                requested_mode: None,
                client_ref: None,
            },
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    kernel.writer.flush().await.unwrap();
    let andromeda_runtime::sessions::SessionView::Full(view) = created.view else {
        panic!("a new session is readable");
    };
    let own = view.id;
    let (status, body) = call(
        &router,
        lisa,
        "GET",
        &format!("/v2/audit?session={own}"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["session"] == own.to_string()),
        "{body}"
    );
}

/// T03 §4.8: an operator's export streams the runtime's NDJSON, from the
/// header line to the end line, and is recorded as `audit.exported`; an
/// emergency stop does not block it (the row allows it).
#[tokio::test]
async fn an_operator_exports_and_the_export_is_recorded() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    kernel.stopped.store(true, Ordering::SeqCst);
    let (status, kind, body) = raw(
        &router,
        f.me + 3,
        "POST",
        "/v2/audit/export",
        r#"{"format":"ndjson"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(kind, "application/x-ndjson");
    let lines: Vec<Value> = body
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(lines.first().unwrap().get("export").is_some(), "{body}");
    assert!(lines.last().unwrap().get("export_end").is_some(), "{body}");
    let exported = f
        .audit()
        .into_iter()
        .find(|r| r["kind"] == "audit.exported")
        .expect("the export is recorded");
    assert_eq!(exported["principal"], "operator");
    let (status, kind, _) = raw(
        &router,
        f.me + 3,
        "POST",
        "/v2/audit/export",
        r#"{"format":"csv"}"#,
    )
    .await;
    assert_eq!(status, 200);
    assert!(kind.starts_with("text/csv"), "{kind}");
}

/// Adversarial (T03 §4.8, the endpoint table): the kernel, LISA and tool
/// accounts export nothing and leave no `audit.exported`; the kernel and
/// tool accounts cannot query; a body the runtime does not take is 400.
#[tokio::test]
async fn only_humans_export_and_others_cannot_read() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    for uid in [f.me, f.me + 1, f.me + 2] {
        let (status, _, body) = raw(
            &router,
            uid,
            "POST",
            "/v2/audit/export",
            r#"{"format":"ndjson"}"#,
        )
        .await;
        assert!(
            status == 401 || status == 403,
            "uid +{}: {status} {body}",
            uid - f.me
        );
        assert!(!body.contains("export_end"));
    }
    for uid in [f.me, f.me + 2] {
        let (status, body) = call(&router, uid, "GET", "/v2/audit?limit=1", "").await;
        assert!(
            status == 401 || status == 403,
            "uid +{}: {status}",
            uid - f.me
        );
        assert!(body.get("records").is_none());
    }
    let (status, body) = call(
        &router,
        f.me + 3,
        "POST",
        "/v2/audit/export",
        r#"{"format":"xml"}"#,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("bad_request")),
        "{body}"
    );
    assert!(!f.kinds().iter().any(|k| k == "audit.exported"));
}
