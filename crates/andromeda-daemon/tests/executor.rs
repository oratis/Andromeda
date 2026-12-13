//! The executor service inside `andromedad` (T06-10, Track B): opened over
//! step 7's helper link after step 7, it serves `/v2/exec` and the
//! kernel's own runs.

mod support;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use andromeda_core::{NetworkNeed, PostureKind};
use andromeda_daemon::executor::{LinkBackend, exec_rules};
use andromeda_daemon::posture::{HelperLink, Intervals, maintain};
use andromeda_executor::backend::{BackendError, SandboxBackend};
use andromeda_executor::proto::{
    ClientMessage, Direction, Frame, FrameDecoder, HelloOk, HelperCapabilities, HelperMessage,
};
use andromeda_runtime::sessions::KernelContext as _;
use serde_json::{Value, json};
use support::{Fixture, call};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// A helper's capabilities: the executor's golden handshake.
fn handshake() -> HelperCapabilities {
    let mut wire: Value = serde_json::from_str(include_str!(
        "../../andromeda-executor/tests/golden/hello_ok.json"
    ))
    .unwrap();
    // The message's `type` tag is the frame's, not the body's.
    wire.as_object_mut().unwrap().remove("type");
    let hello: HelloOk = serde_json::from_value(wire).unwrap();
    *hello.capabilities.unwrap()
}

/// Less than [`handshake`]: no Landlock, no seccomp.
fn weaker() -> HelperCapabilities {
    let mut caps = handshake();
    caps.landlock.abi = None;
    caps.landlock.fs = false;
    caps.landlock.net = false;
    caps.landlock.scopes = false;
    caps.seccomp.available = false;
    caps
}

/// What the fake helper is told to do.
#[allow(dead_code)] // `Close` is the posture tests'
enum Cmd {
    /// Take the next connection with this handshake.
    Serve(HelperCapabilities),
    /// Push `capabilities_changed`.
    Push(HelperCapabilities),
    /// Close the connection.
    Close,
}

/// A privileged helper that speaks just enough of the protocol: the
/// handshake, `pong`, `capabilities_changed`, and closing. The receiver
/// hears of each connection that ended, from either side.
fn fake_helper(
    socket: &Path,
) -> (
    tokio::sync::mpsc::UnboundedSender<Cmd>,
    tokio::sync::mpsc::UnboundedReceiver<()>,
) {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Cmd>();
    let (ended_tx, ended) = tokio::sync::mpsc::unbounded_channel::<()>();
    tokio::spawn(async move {
        let send = |message: &HelperMessage| {
            message
                .to_frame()
                .unwrap()
                .encode(Direction::ToClient)
                .unwrap()
        };
        while let Some(cmd) = rx.recv().await {
            let Cmd::Serve(caps) = cmd else { continue };
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut decoder = FrameDecoder::new(Direction::ToHelper);
            let mut buf = vec![0_u8; 65536];
            let mut greeted = false;
            // A write the client no longer reads (it dropped the
            // connection) ends the connection, as a closed read does.
            'connection: loop {
                tokio::select! {
                    n = stream.read(&mut buf) => {
                        let Ok(n) = n else { break };
                        if n == 0 { break; }
                        decoder.push(&buf[..n]);
                        while let Ok(Some(Frame::Control(text))) = decoder.next_frame() {
                            let reply = match ClientMessage::decode(&text) {
                                Ok(ClientMessage::Hello(_)) if !greeted => {
                                    greeted = true;
                                    let mut hello = hello_ok();
                                    hello.capabilities = Some(Box::new(caps.clone()));
                                    Some(send(&HelperMessage::HelloOk(hello)))
                                }
                                Ok(ClientMessage::Ping {}) => Some(send(&HelperMessage::Pong {})),
                                _ => None,
                            };
                            if let Some(reply) = reply
                                && stream.write_all(&reply).await.is_err()
                            {
                                break 'connection;
                            }
                        }
                    }
                    cmd = rx.recv() => match cmd {
                        Some(Cmd::Push(caps)) => {
                            let update = HelperMessage::CapabilitiesChanged(
                                andromeda_executor::proto::CapabilitiesUpdate { capabilities: Box::new(caps) },
                            );
                            if stream.write_all(&send(&update)).await.is_err() {
                                break 'connection;
                            }
                        }
                        Some(Cmd::Close) | None => break,
                        Some(Cmd::Serve(_)) => {}
                    },
                }
            }
            let _ = ended_tx.send(());
        }
    });
    (tx, ended)
}

fn hello_ok() -> HelloOk {
    let mut wire: Value = serde_json::from_str(include_str!(
        "../../andromeda-executor/tests/golden/hello_ok.json"
    ))
    .unwrap();
    wire.as_object_mut().unwrap().remove("type");
    serde_json::from_value(wire).unwrap()
}

fn operator_body() -> String {
    json!({"action": {"kind": "execute", "program": "echo", "args": ["hello"], "cwd": "/workspace",
                      "env": {"mode": "minimal"}, "network": "none", "write_roots": [],
                      "limits": {"wall_seconds": 60, "cpu_seconds": null, "memory_bytes": null,
                                 "max_processes": null, "output_bytes": 1_048_576}},
           "stdin": "none", "tty": false})
    .to_string()
}

/// After step 7 the kernel holds the executor service, whether or not a
/// helper is connected: `/v2/exec` is answered by the service itself (no
/// helper here: no sandbox for the profile), not by the route's "not
/// running", and its in-flight table is in place.
#[tokio::test]
async fn the_service_is_open_after_step_seven() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let kernel = f.boot().await.unwrap();
    assert!(kernel.exec.is_some() && kernel.executor.is_some());
    let (status, body) = call(
        &kernel.control_router(),
        f.me + 3,
        "POST",
        "/v2/exec",
        &operator_body(),
    )
    .await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"], "sandbox_unavailable");
    assert_ne!(body["message"], "the executor is not running", "{body}");
    assert!(f.kernel().join("exec/inflight.json").exists());
    kernel.stop("test").await;
}

/// Executions a previous instance left in its in-flight table are settled
/// at the open (`exec.finished`, `orphaned`), through the kernel's audit
/// log: the service's audit sink is wired.
#[tokio::test]
async fn executions_a_previous_instance_left_are_recorded() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    f.boot().await.unwrap().stop("test").await;
    let exec = uuid::Uuid::new_v4().to_string();
    std::fs::write(
        f.kernel().join("exec/inflight.json"),
        json!({"schema": 1, "execs": [{"exec": exec, "principal": "operator", "session": null,
                                       "call": null, "started_at": "2026-12-12T00:00:00Z", "pid": 4242}]})
        .to_string(),
    )
    .unwrap();
    f.boot().await.unwrap().stop("test").await;
    let orphaned: Vec<Value> = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"] == "exec.finished" && r["data"]["reason"] == "orphaned")
        .collect();
    assert_eq!(orphaned.len(), 1);
    assert_eq!(orphaned[0]["data"]["exec"], exec);
}

/// The rules the service enforces are the generation's `[exec]` and the
/// built-in `[ceiling]`, the network bound by posture kind.
#[tokio::test]
async fn the_rules_are_the_generations_exec_and_the_ceiling() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let kernel = f.boot().await.unwrap();
    let snapshot = kernel.context.snapshot();
    let personal = exec_rules(&snapshot.rules, PostureKind::Personal);
    assert_eq!(personal.default_profile.as_str(), "workspace");
    assert_eq!(
        (
            personal.max.wall_seconds,
            personal.max.memory_bytes,
            personal.max.max_processes,
            personal.max.output_bytes
        ),
        (3600, 4_294_967_296, 1024, 8_388_608)
    );
    assert_eq!(personal.max_network, NetworkNeed::Allowlist);
    assert_eq!(
        exec_rules(&snapshot.rules, PostureKind::Disposable).max_network,
        NetworkNeed::Full
    );
    kernel.stop("test").await;
}

/// The backend over the link: nothing without a helper; with one, its
/// capabilities are the connection's handshake even after the helper
/// pushes less (#313 review: a push lowers the posture, never what a spawn
/// must have). Adversarial: following the latest report would let a
/// helper that claims less lower the sandbox every spawn requires.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_backend_keeps_the_handshake_as_its_floor() {
    let none = LinkBackend::new(HelperLink::new(None));
    assert_eq!(
        (none.name(), none.capabilities()),
        ("none".to_owned(), None)
    );
    assert!(matches!(none.list().await, Err(BackendError::Unavailable)));

    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    let socket = dir.path().join("helper.sock");
    let (helper, _ended) = fake_helper(&socket);
    let link = HelperLink::new(None);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(maintain(
        Arc::clone(&booted.posture),
        socket.clone(),
        link.clone(),
        Intervals {
            mounts: Duration::from_millis(100),
            periodic: Duration::from_secs(3600),
        },
        async {
            let _ = stopped.await;
        },
    ));
    let mut clients = link.subscribe();
    helper.send(Cmd::Serve(handshake())).unwrap();
    clients.wait_for(Option::is_some).await.unwrap();
    let backend = LinkBackend::new(link.clone());
    assert_eq!(backend.capabilities(), Some(handshake()));
    assert_eq!(backend.name(), handshake().backend);

    let mut reports = link.subscribe_reported();
    reports.borrow_and_update();
    helper.send(Cmd::Push(weaker())).unwrap();
    reports
        .wait_for(|r| r.as_deref() == Some(&weaker()))
        .await
        .unwrap();
    assert_eq!(backend.capabilities(), Some(handshake()), "the floor stays");

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    booted.stop("test").await;
}
