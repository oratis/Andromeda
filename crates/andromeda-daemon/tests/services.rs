#![cfg(unix)]
//! `GET /v2/services` and `POST /v2/services/{name}/restart` (F06 §3.3,
//! T04 §4.6) on a booted kernel: 503 until the supervisor exists; with
//! one, the list and an audited restart; who may call, from the table.

#[macro_use]
mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use andromeda_core::NetworkNeed;
use andromeda_daemon::supervisor::{
    BasicRequests, Launch, ServiceAudit, ServiceEvent, ServiceProcess, Supervisor, SupervisorConfig,
};
use andromeda_executor::proto::{Requirements, SpawnRequest};
use andromeda_harness::{ServiceManifest, ServiceSource};
use serde_json::Value;
use support::{Fixture, call};
use tokio::sync::mpsc;

type BoxFut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// A helper whose processes start and run until signalled.
struct Runs;

impl Launch for Runs {
    fn spawn(&self, _: SpawnRequest) -> BoxFut<'_, Result<ServiceProcess, String>> {
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(16);
            let (signals, mut signal_rx) = mpsc::channel::<andromeda_executor::proto::Signal>(4);
            tokio::spawn(async move {
                let _ = tx.send(ServiceEvent::Started { pid: Some(42) }).await;
                if let Some(signal) = signal_rx.recv().await {
                    let _ = tx
                        .send(ServiceEvent::Exited(
                            andromeda_daemon::supervisor::ExitInfo {
                                code: None,
                                signal: Some(signal.as_str().to_owned()),
                                oom_kill: false,
                            },
                        ))
                        .await;
                }
            });
            Ok(ServiceProcess {
                events: rx,
                signals,
            })
        })
    }
}

/// A supervisor of one service, `web`, auditing into the kernel's log.
fn supervisor(kernel: &andromeda_daemon::boot::Booted, logs: &std::path::Path) -> Arc<Supervisor> {
    let text = "schema = 1\nname = \"web\"\naccount = \"tool\"\nargv = [\"/usr/bin/svc\"]\n\
                cwd = \"/workspace\"\nprofile = \"desktop\"\nrestart = \"always\"\n";
    let manifest =
        ServiceManifest::parse("harness/services/web.toml", text, ServiceSource::Generation)
            .unwrap();
    let cfg = SupervisorConfig {
        backoff: vec![Duration::from_millis(10)],
        crash_window: Duration::from_secs(60),
        crash_max: 3,
        ready_reset: Duration::from_secs(60),
        kill_wait: Duration::from_secs(5),
        log_max_bytes: 1024,
        log_keep: 2,
        probe_roots: vec![std::path::PathBuf::from("/")],
        probe_forbidden: vec![],
    };
    let requests = Arc::new(BasicRequests {
        path: "/usr/bin:/bin".into(),
        network: NetworkNeed::GatewayOnly,
        require: Requirements {
            landlock: true,
            seccomp: true,
            cgroup: true,
        },
    });
    Arc::new(
        Supervisor::start(
            vec![manifest],
            "cli",
            &(Arc::new(Runs) as Arc<dyn Launch>),
            &(requests as Arc<dyn andromeda_daemon::supervisor::ServiceRequests>),
            &(Arc::new(kernel.audit.clone()) as Arc<dyn ServiceAudit>),
            &cfg,
            logs,
        )
        .unwrap(),
    )
}

/// T04 §4.12 row 1: until boot step 13 starts the supervisor, both
/// endpoints say the sandbox is unavailable.
#[tokio::test]
async fn without_a_supervisor_both_answer_sandbox_unavailable() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    assert!(kernel.supervisor.is_none());
    let router = kernel.control_router();
    let operator = f.me + 3;
    for (method, path) in [
        ("GET", "/v2/services"),
        ("POST", "/v2/services/lisa/restart"),
    ] {
        let (status, body) = call(&router, operator, method, path, "").await;
        assert_eq!(
            (status, body["error"].as_str()),
            (503, Some("sandbox_unavailable")),
            "{path}"
        );
    }
}

/// F06 §3.3: the list, and an operator's restart, audited first.
#[tokio::test]
async fn an_operator_lists_and_restarts_services() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let logs = tempfile::tempdir().unwrap();
    kernel.supervisor = Some(supervisor(&kernel, logs.path()));
    let router = kernel.control_router();
    let operator = f.me + 3;
    // Wait for `web` to start.
    let mut listed = Value::Null;
    for _ in 0..200 {
        let (status, body) = call(&router, operator, "GET", "/v2/services", "").await;
        assert_eq!(status, 200, "{body}");
        if body["services"][0]["pid"] == 42 {
            listed = body;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let web = &listed["services"][0];
    assert_eq!(web["name"], "web");
    assert_eq!(web["account"], "tool");
    assert_eq!(web["restarts_in_window"], 0);
    assert!(web["uptime_seconds"].is_u64(), "{web}");
    for key in ["memory_bytes", "memory_source", "cpu_seconds", "cpu_millis"] {
        assert!(web[key].is_null(), "{key}");
    }
    assert_eq!(listed["components"], serde_json::json!([]));
    assert!(listed["sampled_at"].as_str().unwrap().ends_with('Z'));

    let (status, body) = call(&router, operator, "POST", "/v2/services/web/restart", "").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        serde_json::json!({"service": "web", "state": "starting"})
    );
    let requested = f
        .audit()
        .into_iter()
        .find(|r| r["kind"] == "service.restarted" && r["data"]["reason"] == "requested")
        .expect("the request is audited");
    assert_eq!(requested["principal"], "operator");
    assert_eq!(requested["data"]["service"], "web");
    // `{}` is an empty body too; anything else is refused.
    let (status, _) = call(&router, operator, "POST", "/v2/services/web/restart", "{}").await;
    assert_eq!(status, 200);
    let (status, body) = call(
        &router,
        operator,
        "POST",
        "/v2/services/web/restart",
        r#"{"force":true}"#,
    )
    .await;
    assert_eq!((status, body["error"].as_str()), (400, Some("bad_request")));
}

/// An unknown service is 404 and leaves no audit record of a request.
#[tokio::test]
async fn an_unknown_service_is_not_found_and_not_audited() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let logs = tempfile::tempdir().unwrap();
    kernel.supervisor = Some(supervisor(&kernel, logs.path()));
    let router = kernel.control_router();
    for name in ["nope", "web%2F..", "lisa"] {
        let (status, body) = call(
            &router,
            f.me + 3,
            "POST",
            &format!("/v2/services/{name}/restart"),
            "",
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (404, Some("not_found")),
            "{name}"
        );
    }
    assert!(
        !f.audit()
            .iter()
            .any(|r| r["kind"] == "service.restarted" && r["data"]["reason"] == "requested")
    );
}

/// Adversarial (T04 §4.5, the endpoint table): LISA, a tool and the
/// kernel account cannot list or restart services; a restart during an
/// emergency stop is refused, the list is not.
#[tokio::test]
async fn only_humans_reach_services_and_a_stop_blocks_restarts() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let logs = tempfile::tempdir().unwrap();
    kernel.supervisor = Some(supervisor(&kernel, logs.path()));
    let router = kernel.control_router();
    for uid in [f.me, f.me + 1, f.me + 2] {
        for (method, path) in [
            ("GET", "/v2/services"),
            ("POST", "/v2/services/web/restart"),
        ] {
            let (status, _) = call(&router, uid, method, path, "").await;
            assert!(
                status == 401 || status == 403,
                "uid +{} {path}: {status}",
                uid - f.me
            );
        }
    }
    assert!(
        !f.audit()
            .iter()
            .any(|r| r["kind"] == "service.restarted" && r["data"]["reason"] == "requested")
    );
    kernel.stopped.store(true, Ordering::SeqCst);
    let (status, body) = call(&router, f.me + 3, "POST", "/v2/services/web/restart", "").await;
    assert_eq!((status, body["error"].as_str()), (503, Some("stopped")));
    let (status, _) = call(&router, f.me + 3, "GET", "/v2/services", "").await;
    assert_eq!(status, 200);
}
