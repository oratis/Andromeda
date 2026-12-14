#![cfg(unix)]
//! `POST /v2/exec` and `POST /v2/exec/{id}/signal` (T06 §4.12) on a booted
//! kernel, with a scripted executor behind `Booted.exec`: who runs what,
//! the NDJSON stream as the service sends it, refusals with their codes,
//! signals, and what nobody else can do.

#[macro_use]
mod support;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::Principal;
use andromeda_daemon::exec::ExecPort;
use andromeda_executor::api::{ExecEvent, ExecId, ExecRequest, ExecState, SignalResponse};
use andromeda_executor::proto::{Signal, SignalTarget};
use andromeda_executor::{ExecError, ExecOrigin, ExecStream};
use serde_json::{Value, json};
use support::{Fixture, call};
use tokio::sync::mpsc;

type BoxFut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

const SESSION: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";
const CALL: &str = "c41d0e77-5b1a-4a8e-9f63-2b7f1d0a9e45";

/// The executor: each start answers `events` (or `refuse`), and every
/// start and signal is recorded. `closed` notes that the client went away.
#[derive(Default)]
struct Scripted {
    events: Vec<Value>,
    refuse: Option<fn() -> ExecError>,
    hold: bool,
    started: Mutex<Vec<(ExecOrigin, ExecRequest)>>,
    signals: Mutex<Vec<(ExecId, Principal, Signal, SignalTarget)>>,
    ids: Mutex<Vec<ExecId>>,
    closed: Arc<Mutex<bool>>,
}

impl ExecPort for Scripted {
    fn start(
        &self,
        origin: ExecOrigin,
        request: ExecRequest,
    ) -> BoxFut<'_, Result<ExecStream, ExecError>> {
        self.started.lock().unwrap().push((origin, request));
        Box::pin(async move {
            if let Some(refuse) = self.refuse {
                return Err(refuse());
            }
            let id = ExecId::new();
            self.ids.lock().unwrap().push(id);
            let (tx, rx) = mpsc::channel(8);
            let events: Vec<ExecEvent> = self
                .events
                .iter()
                .map(|event| {
                    let mut event = event.clone();
                    event["exec"] = json!(id.to_string());
                    serde_json::from_value(event).unwrap()
                })
                .collect();
            let hold = self.hold;
            let closed = Arc::clone(&self.closed);
            tokio::spawn(async move {
                for event in events {
                    if tx.send(event).await.is_err() {
                        break;
                    }
                }
                if hold {
                    tx.closed().await;
                    *closed.lock().unwrap() = true;
                }
            });
            Ok(ExecStream { id, events: rx })
        })
    }

    fn signal(
        &self,
        id: ExecId,
        by: Principal,
        signal: Signal,
        target: SignalTarget,
    ) -> BoxFut<'_, Result<SignalResponse, ExecError>> {
        self.signals.lock().unwrap().push((id, by, signal, target));
        let known = self.ids.lock().unwrap().contains(&id);
        Box::pin(async move {
            if !known || by == Principal::Harness {
                return Err(ExecError::NotFound);
            }
            Ok(SignalResponse {
                exec: id,
                delivered: true,
                state: ExecState::Running,
            })
        })
    }
}

/// T06 §4.12.6's example lines, the `exec` id filled in per start.
fn events() -> Vec<Value> {
    vec![
        json!({"event": "accepted", "exec": "", "profile": "workspace", "account": "tool", "network": "none"}),
        json!({"event": "stdout", "exec": "", "seq": 1, "data": "hello\n"}),
        json!({"event": "stderr", "exec": "", "seq": 2, "data_b64": "G1szMm0="}),
        json!({"event": "exit", "exec": "", "reason": "exited", "exit_code": 0, "signal": null,
               "wall_ms": 12, "cpu_user_ms": null, "cpu_sys_ms": null, "memory_peak_bytes": null,
               "oom_killed": false, "leftovers_killed": 0, "stdout_bytes": 6, "stderr_bytes": 5,
               "truncated": false, "spill_bytes": 0, "spill_dropped_bytes": 0, "error": null,
               "audit_seq": null}),
    ]
}

fn operator_body() -> String {
    json!({"action": {"kind": "execute", "program": "echo", "args": ["hello"], "cwd": "/workspace",
                      "env": {"mode": "minimal"}, "network": "none", "write_roots": [],
                      "limits": {"wall_seconds": 60, "cpu_seconds": null, "memory_bytes": null,
                                 "max_processes": null, "output_bytes": 1_048_576}},
           "stdin": "none", "tty": false})
    .to_string()
}

fn harness_body() -> String {
    let mut body: Value = serde_json::from_str(&operator_body()).unwrap();
    body["session"] = json!(SESSION);
    body["call"] = json!(CALL);
    body.to_string()
}

/// One request; the status, the headers and the raw body.
async fn raw(
    router: &axum::Router,
    uid: u32,
    path: &str,
    body: String,
) -> (u16, axum::http::HeaderMap, String) {
    use axum::extract::ConnectInfo;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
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
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
}

/// T04 §4.12 row 1: without the helper the executor service (opened after
/// boot step 7, helper or not, T06-10) has no sandbox; and with no service
/// at all (one that could not open), both routes answer the same.
#[tokio::test]
async fn without_an_executor_both_answer_sandbox_unavailable() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    assert!(kernel.exec.is_some(), "opened after step 7, helper or not");
    let router = kernel.control_router();
    let (status, body) = call(&router, f.me + 3, "POST", "/v2/exec", &operator_body()).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (503, Some("sandbox_unavailable")),
        "{body}"
    );
    kernel.exec = None;
    let router = kernel.control_router();
    let (status, body) = call(&router, f.me + 3, "POST", "/v2/exec", &operator_body()).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (503, Some("sandbox_unavailable"))
    );
    let path = format!("/v2/exec/{}/signal", ExecId::new());
    let (status, body) = call(&router, f.me + 3, "POST", &path, r#"{"signal":"TERM"}"#).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (503, Some("sandbox_unavailable"))
    );
}

/// T06 §4.12.1, §4.12.6: an operator's command streams the service's
/// events as NDJSON, with the execution id in a header.
#[tokio::test]
async fn an_operator_command_streams_the_services_events() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let port = Arc::new(Scripted {
        events: events(),
        ..Scripted::default()
    });
    kernel.exec = Some(Arc::clone(&port) as Arc<dyn ExecPort>);
    let router = kernel.control_router();
    let (status, headers, body) = raw(&router, f.me + 3, "/v2/exec", operator_body()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(headers["content-type"], "application/x-ndjson");
    let id = port.ids.lock().unwrap()[0];
    assert_eq!(headers["x-andromeda-exec-id"], id.to_string());
    let lines: Vec<Value> = body
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let kinds: Vec<&str> = lines.iter().map(|l| l["event"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["accepted", "stdout", "stderr", "exit"]);
    assert!(lines.iter().all(|l| l["exec"] == id.to_string()));
    assert_eq!(lines[1]["data"], "hello\n");
    assert_eq!(lines[2]["data_b64"], "G1szMm0=");
    let started = port.started.lock().unwrap();
    assert_eq!(started[0].0, ExecOrigin::Operator);
    assert_eq!(started[0].1.stdin, andromeda_executor::api::StdinMode::None);
}

/// T06 §4.12.1: the harness runs only in the session and call it names;
/// an operator names neither.
#[tokio::test]
async fn the_origin_follows_the_caller() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let port = Arc::new(Scripted {
        events: events(),
        ..Scripted::default()
    });
    kernel.exec = Some(Arc::clone(&port) as Arc<dyn ExecPort>);
    let router = kernel.control_router();
    let lisa = f.me + 1;
    let (status, _, _) = raw(&router, lisa, "/v2/exec", harness_body()).await;
    assert_eq!(status, 200);
    assert_eq!(
        port.started.lock().unwrap()[0].0,
        ExecOrigin::Authorized {
            session: SESSION.parse().unwrap(),
            call: CALL.parse().unwrap(),
        }
    );
    for (uid, body) in [(lisa, operator_body()), (f.me + 3, harness_body())] {
        let (status, body) = call(&router, uid, "POST", "/v2/exec", &body).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("bad_request")),
            "{body}"
        );
    }
    for body in [
        "",
        "{}",
        r#"{"action":{"kind":"reason"},"stdin":"none","tty":false,"extra":1}"#,
    ] {
        let (status, _) = call(&router, f.me + 3, "POST", "/v2/exec", body).await;
        assert_eq!(status, 400, "{body:?}");
    }
    assert_eq!(
        port.started.lock().unwrap().len(),
        1,
        "only the valid request reached the service"
    );
}

/// The service's refusals keep their status, code and details.
#[tokio::test]
async fn refusals_keep_the_services_codes() {
    let f = fixture!();
    for (refuse, status, code) in [
        (
            (|| ExecError::ActionMismatch) as fn() -> ExecError,
            422,
            "action_mismatch",
        ),
        (|| ExecError::Concurrency, 429, "budget_exhausted"),
        (
            || ExecError::NotAuthorized {
                why: "call_not_found",
            },
            403,
            "exec_not_authorized",
        ),
        (
            || ExecError::SandboxUnavailable {
                profile: "workspace".into(),
            },
            503,
            "sandbox_unavailable",
        ),
    ] {
        let mut kernel = f.boot().await.unwrap();
        kernel.exec = Some(Arc::new(Scripted {
            refuse: Some(refuse),
            ..Scripted::default()
        }) as Arc<dyn ExecPort>);
        let router = kernel.control_router();
        let (got, body) = call(&router, f.me + 1, "POST", "/v2/exec", &harness_body()).await;
        assert_eq!(
            (got, body["error"].as_str()),
            (status, Some(code)),
            "{body}"
        );
        match code {
            "budget_exhausted" => assert_eq!(body["details"]["dimension"], "concurrent_exec"),
            "exec_not_authorized" => assert_eq!(body["details"]["why"], "call_not_found"),
            "sandbox_unavailable" => assert_eq!(body["details"]["profile"], "workspace"),
            _ => assert!(body.get("details").is_none()),
        }
        // Stopped, not dropped: the next boot of this volume must not find
        // the audit writer of this one still holding it.
        kernel.stop("test").await;
    }
}

/// T06 §4.12.9: signals reach the service with who asked and the target
/// (the group by default); a malformed id is as unknown as any other.
#[tokio::test]
async fn signals_go_to_the_service() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let port = Arc::new(Scripted {
        events: events(),
        ..Scripted::default()
    });
    kernel.exec = Some(Arc::clone(&port) as Arc<dyn ExecPort>);
    let router = kernel.control_router();
    raw(&router, f.me + 3, "/v2/exec", operator_body()).await;
    let id = port.ids.lock().unwrap()[0];
    let path = format!("/v2/exec/{id}/signal");
    let (status, body) = call(&router, f.me + 3, "POST", &path, r#"{"signal":"TERM"}"#).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        json!({"exec": id.to_string(), "delivered": true, "state": "running"})
    );
    let (status, _) = call(
        &router,
        f.me + 3,
        "POST",
        &path,
        r#"{"signal":"KILL","target":"process"}"#,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        port.signals.lock().unwrap()[..],
        [
            (id, Principal::Operator, Signal::Term, SignalTarget::Group),
            (id, Principal::Operator, Signal::Kill, SignalTarget::Process),
        ]
    );
    for body in [r#"{"signal":"SEGV"}"#, "{}", r#"{"signal":"TERM","pid":1}"#] {
        let (status, _) = call(&router, f.me + 3, "POST", &path, body).await;
        assert_eq!(status, 400, "{body}");
    }
    for bad in ["not-an-id", "..%2F..%2Fstop-all"] {
        let (status, body) = call(
            &router,
            f.me + 3,
            "POST",
            &format!("/v2/exec/{bad}/signal"),
            r#"{"signal":"TERM"}"#,
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (404, Some("not_found")),
            "{bad}"
        );
    }
    // The route passes who asked; the service keeps the harness to its own
    // executions (Track B's `signals_respect_who_started_the_execution`),
    // and its `not_found` comes back as it is.
    let (status, _) = call(&router, f.me + 1, "POST", &path, r#"{"signal":"KILL"}"#).await;
    assert_eq!(status, 404);
    assert_eq!(port.signals.lock().unwrap()[2].1, Principal::Harness);
}

/// Adversarial (T04 §4.5, T06 §4.12): the tool and kernel accounts run
/// nothing and signal nothing; during an emergency stop nobody does; a
/// client that goes away ends the stream for the service.
#[tokio::test]
async fn nobody_else_runs_anything_and_a_vanished_client_is_noticed() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let port = Arc::new(Scripted {
        events: events()[..2].to_vec(),
        hold: true,
        ..Scripted::default()
    });
    kernel.exec = Some(Arc::clone(&port) as Arc<dyn ExecPort>);
    let router = kernel.control_router();
    let path = format!("/v2/exec/{}/signal", ExecId::new());
    for uid in [f.me, f.me + 2] {
        let (status, _) = call(&router, uid, "POST", "/v2/exec", &operator_body()).await;
        assert!(
            status == 401 || status == 403,
            "uid +{}: {status}",
            uid - f.me
        );
        let (status, _) = call(&router, uid, "POST", &path, r#"{"signal":"KILL"}"#).await;
        assert!(
            status == 401 || status == 403,
            "uid +{}: {status}",
            uid - f.me
        );
    }
    assert!(port.started.lock().unwrap().is_empty());
    assert!(port.signals.lock().unwrap().is_empty());

    // A client that reads the first lines and goes away.
    {
        use axum::extract::ConnectInfo;
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri("/v2/exec")
            .body(axum::body::Body::from(operator_body()))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(andromeda_daemon::listen::UdsPeer(Some(
                andromeda_daemon::peer::PeerCred {
                    uid: f.me + 3,
                    gid: f.me + 3,
                    pid: None,
                    pid_start: None,
                },
            ))));
        let response = router.clone().oneshot(request).await.unwrap();
        let mut body = response.into_body();
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert!(String::from_utf8_lossy(&first).contains("\"accepted\""));
        drop(body);
    }
    for _ in 0..200 {
        if *port.closed.lock().unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        *port.closed.lock().unwrap(),
        "the service sees the client go"
    );

    kernel.stopped.store(true, Ordering::SeqCst);
    let (status, body) = call(&router, f.me + 3, "POST", "/v2/exec", &operator_body()).await;
    assert_eq!((status, body["error"].as_str()), (503, Some("stopped")));
    let (status, _) = call(&router, f.me + 1, "POST", &path, r#"{"signal":"KILL"}"#).await;
    assert_eq!(status, 503);
    assert_eq!(port.started.lock().unwrap().len(), 1);
}
