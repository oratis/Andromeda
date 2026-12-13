//! Startup step 7 and the posture while running (T04 §4.3, T07 §4.8,
//! §4.9: the daemon side of T07-9 and T07-10).
#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use andromeda_daemon::posture::{HelperLink, Intervals, maintain};
use andromeda_env::Trigger;
use andromeda_executor::proto::{
    ChannelWithdrawn, ClientMessage, Direction, Frame, FrameDecoder, HelloOk, HelperCapabilities,
    HelperMessage,
};
use andromeda_runtime::sessions::KernelContext as _;
use chrono::Utc;
use serde_json::Value;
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

fn determined(f: &Fixture) -> Vec<Value> {
    f.audit()
        .into_iter()
        .filter(|r| r["kind"] == "posture.determined")
        .collect()
}

/// Startup records the posture (no helper here: no sandbox) and puts it in
/// the kernel context; `GET /v2/posture` shows it to every principal let
/// in, the report only to the operator.
#[tokio::test]
async fn startup_determines_the_posture_and_serves_it_by_principal() {
    let f = fixture!();
    let booted = f.boot().await.unwrap();
    let records = determined(&f);
    assert_eq!(records.len(), 1, "{records:?}");
    let record = &records[0]["data"];
    assert_eq!(record["trigger"], "startup");
    assert_eq!(record["previous_digest"], Value::Null);
    assert!(
        record.get("report").is_none(),
        "the report stays out of the audit"
    );
    let snapshot = booted.context.snapshot();
    assert_eq!(record["digest"], snapshot.posture_digest);
    assert_eq!(snapshot.posture.sandbox_backend, "none");
    // Step 7's outputs: no helper here, and the posture put in force.
    assert!(booted.helper.current().is_none());
    assert!(booted.helper.handshake().is_none());
    assert!(booted.helper.reported().is_none());
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(50),
            booted.helper.connected()
        )
        .await
        .is_err(),
        "connected() waits for a helper"
    );
    let change = booted.posture.changes().borrow().clone().unwrap();
    assert_eq!(change.digest, snapshot.posture_digest);

    let router = booted.control_router();
    let me = f.me;
    let (status, operator) = call(&router, me + 3, "GET", "/v2/posture", "").await;
    assert_eq!(status, 200, "{operator}");
    assert_eq!(operator["digest"], record["digest"]);
    assert_eq!(operator["posture"]["sandbox_backend"], "none");
    assert!(operator["report"].is_object(), "{operator}");
    // The kernel, the harness and the tool account: the same posture, no
    // report.
    for uid in [me, me + 1, me + 2] {
        let (status, body) = call(&router, uid, "GET", "/v2/posture", "").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["digest"], operator["digest"]);
        assert!(body.get("report").is_none(), "{body}");
        assert!(body["explain"].is_object(), "{body}");
    }
    booted.stop("test").await;
}

/// A helper that connects changes the posture: it is recorded (with the
/// previous digest) and put in force whole, the executor's attestation
/// with it. The same environment again records nothing. The helper going
/// away puts the startup posture back.
#[tokio::test]
async fn a_new_posture_is_recorded_and_put_in_force_and_the_same_one_is_not() {
    // The default profile, which the handshake is read with, is refused
    // under /tmp (it grants /tmp, where the volume would be).
    let Some(f) = Fixture::new_in(std::path::Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    let before = booted.context.snapshot();
    assert!(
        booted
            .posture
            .evaluate(
                Trigger::HelperConnected,
                Some(Some(handshake())),
                Utc::now()
            )
            .await
            .unwrap()
    );
    let after = booted.context.snapshot();
    assert_ne!(after.posture_digest, before.posture_digest);
    assert_ne!(after.posture.sandbox_backend, "none");
    assert_ne!(
        after.executor, before.executor,
        "the executor's attestation follows"
    );
    let records = determined(&f);
    let record = &records.last().unwrap()["data"];
    assert_eq!(record["trigger"], "helper_connected");
    assert_eq!(record["previous_digest"], before.posture_digest);
    assert_eq!(record["digest"], after.posture_digest);
    assert!(
        record["changed"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("sandbox_backend")),
        "{record}"
    );
    let (_, view) = call(&booted.control_router(), f.me + 3, "GET", "/v2/posture", "").await;
    assert_eq!(view["digest"], after.posture_digest);
    let mut changes = booted.posture.changes();
    let change = changes.borrow_and_update().clone().unwrap();
    assert_eq!(change.digest, after.posture_digest);
    assert_eq!(change.new_personal_mounts, Vec::<std::path::PathBuf>::new());

    // Nothing changed: nothing recorded, nothing replaced.
    let kinds = f.kinds().len();
    assert!(
        !booted
            .posture
            .evaluate(Trigger::Periodic, None, Utc::now())
            .await
            .unwrap()
    );
    assert_eq!(f.kinds().len(), kinds);
    assert_eq!(
        booted.context.snapshot().posture_digest,
        after.posture_digest
    );
    assert!(
        !changes.has_changed().unwrap(),
        "nothing new was put in force"
    );

    // The helper goes away: no sandbox again, as at startup.
    assert!(
        booted
            .posture
            .evaluate(Trigger::HelperLost, Some(None), Utc::now())
            .await
            .unwrap()
    );
    assert_eq!(
        booted.context.snapshot().posture_digest,
        before.posture_digest
    );
    assert_eq!(
        determined(&f).last().unwrap()["data"]["trigger"],
        "helper_lost"
    );
    booted.stop("test").await;
}

/// 00 §4.3: the viewer, unauthenticated and without a redactor yet, does
/// not get the posture (#313 review).
#[test]
fn the_viewer_cannot_read_the_posture() {
    use andromeda_core::Principal;
    let row = andromeda_daemon::endpoints::ENDPOINTS
        .iter()
        .find(|e| e.path() == "/v2/posture")
        .unwrap();
    assert!(!row.allows(Principal::Viewer));
    for p in [
        Principal::Operator,
        Principal::Host,
        Principal::Harness,
        Principal::Tool,
        Principal::Kernel,
    ] {
        assert!(row.allows(p), "{p:?}");
    }
}

/// #188: a withdrawn package channel in the handshake reaches the posture
/// as `package_channel_withdrawn`.
#[tokio::test]
async fn a_withdrawn_package_channel_is_in_the_posture() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    let mut caps = handshake();
    caps.root_package_manager.withdrawn = Some(ChannelWithdrawn::Integrity);
    assert!(
        booted
            .posture
            .evaluate(Trigger::HelperConnected, Some(Some(caps)), Utc::now())
            .await
            .unwrap()
    );
    let codes: Vec<String> = booted
        .context
        .snapshot()
        .posture
        .degraded
        .iter()
        .map(|d| d.code.clone())
        .collect();
    assert!(
        codes.iter().any(|c| c == "package_channel_withdrawn"),
        "{codes:?}"
    );
    booted.stop("test").await;
}

/// A record the audit log refuses puts nothing in force: the context, the
/// view and the evaluator stay where they were (#313 review).
#[tokio::test]
async fn a_refused_record_changes_nothing() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    let before = booted.context.snapshot();
    let (_, view_before) = call(&booted.control_router(), f.me + 3, "GET", "/v2/posture", "").await;
    let writer = booted.writer.clone();
    tokio::task::spawn_blocking(move || writer.shutdown())
        .await
        .unwrap()
        .unwrap();
    let refused = booted
        .posture
        .evaluate(
            Trigger::HelperConnected,
            Some(Some(handshake())),
            Utc::now(),
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(andromeda_daemon::posture::PostureError::Audit(_))
        ),
        "{refused:?}"
    );
    let after = booted.context.snapshot();
    assert_eq!(after.posture_digest, before.posture_digest);
    assert_eq!(after.executor, before.executor);
    let (_, view_after) = call(&booted.control_router(), f.me + 3, "GET", "/v2/posture", "").await;
    assert_eq!(view_after["digest"], view_before["digest"]);
    assert_eq!(
        booted.posture.changes().borrow().as_ref().unwrap().digest,
        before.posture_digest
    );
}

/// What the fake helper is told to do.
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

/// The last `posture.determined` record's trigger and digest.
fn last_record(f: &Fixture) -> (String, String) {
    let records = determined(f);
    let data = &records.last().unwrap()["data"];
    (
        data["trigger"].as_str().unwrap().to_owned(),
        data["digest"].as_str().unwrap().to_owned(),
    )
}

async fn eventually(what: &str, done: impl FnMut() -> bool) {
    within(Duration::from_secs(10), what, done).await;
}

async fn within(limit: Duration, what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..limit.as_millis() / 20 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not within {limit:?}: {what}");
}

/// T07-9's loop (#313 review, #320 review): a helper that connects, pushes
/// less, goes away and comes back reporting less. Each time the posture it
/// brings is recorded and in force before the link publishes what led to
/// it, so nothing can spawn on a client, or with a report, whose posture
/// is not yet the one in force. A push lowers the report, never the
/// handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn maintain_records_each_helper_change_before_publishing_it() {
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
    // The moment the link shows a client, its posture is recorded and in
    // force.
    let in_force = |trigger: &str| {
        let (last, digest) = last_record(&f);
        assert_eq!(last, trigger);
        assert_eq!(digest, booted.context.snapshot().posture_digest);
        digest
    };

    // 1. The helper can be reached.
    let mut clients = link.subscribe();
    helper.send(Cmd::Serve(handshake())).unwrap();
    clients.wait_for(Option::is_some).await.unwrap();
    let full = in_force("helper_connected");
    assert_eq!(link.handshake().as_deref(), Some(&handshake()));
    assert_eq!(link.reported().as_deref(), Some(&handshake()));

    // 2. It pushes less: recorded first, then the report lowers; the
    // handshake does not.
    let mut reports = link.subscribe_reported();
    reports.borrow_and_update();
    helper.send(Cmd::Push(weaker())).unwrap();
    reports
        .wait_for(|r| r.as_deref() == Some(&weaker()))
        .await
        .unwrap();
    let lowered = in_force("helper_changed");
    assert_ne!(lowered, full);
    assert_eq!(link.handshake().as_deref(), Some(&handshake()));

    // 3. It goes away: no client, then the loss is recorded.
    helper.send(Cmd::Close).unwrap();
    clients.wait_for(Option::is_none).await.unwrap();
    eventually("helper_lost recorded", || {
        last_record(&f).0 == "helper_lost"
    })
    .await;

    // 4. It comes back reporting less: the weaker posture is in force
    // before the client is published.
    helper.send(Cmd::Serve(weaker())).unwrap();
    clients.wait_for(Option::is_some).await.unwrap();
    let again = in_force("helper_connected");
    assert_eq!(again, lowered);
    assert_eq!(link.handshake().as_deref(), Some(&weaker()));

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("maintain stops when told")
        .unwrap();
    booted.stop("test").await;
}

/// The mount table is compared at the mount interval: a new personal
/// mount is recorded as `mounts_changed`, with the mount named for the
/// sandboxes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maintain_sees_a_new_mount() {
    use andromeda_daemon::posture::{Inputs, PostureState};
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    let root = tempfile::tempdir_in("/var/tmp").unwrap();
    let table = root.path().join("proc/self/mountinfo");
    std::fs::create_dir_all(table.parent().unwrap()).unwrap();
    std::fs::write(&table, "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n").unwrap();
    let inputs = Inputs {
        deploy: andromeda_env::overrides::DeployPosture::default(),
        harness_toml: root.path().join("none/harness.toml"),
        identity: andromeda_env::report::IdentityFinding {
            kernel_uid: Some(f.me),
            harness_uid: Some(f.me + 1),
            tool_uid: Some(f.me + 2),
        },
        ours: Vec::new(),
        workspace: Vec::new(),
        host_channel_vsock: false,
        egress_proxy_running: false,
        profile: Err("not needed".into()),
        fs: Arc::new(andromeda_env::hostfs::FixtureFs::new(root.path())),
        sys: Arc::new(andromeda_env::hostfs::RealSys),
    };
    let state = Arc::new(PostureState::new(
        inputs,
        Arc::clone(&booted.context),
        booted.audit.clone(),
    ));
    state
        .evaluate(Trigger::Startup, Some(None), Utc::now())
        .await
        .unwrap();
    let mut changes = state.changes();
    changes.borrow_and_update();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(maintain(
        Arc::clone(&state),
        root.path().join("no-helper.sock"),
        HelperLink::new(None),
        Intervals {
            mounts: Duration::from_millis(100),
            periodic: Duration::from_secs(3600),
        },
        async {
            let _ = stopped.await;
        },
    ));
    std::fs::write(
        &table,
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:5 /alice /home/alice rw - ext4 /dev/sdb1 rw\n",
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), changes.changed())
        .await
        .expect("a change within 10 s")
        .unwrap();
    let change = changes.borrow().clone().unwrap();
    assert_eq!(change.new_personal_mounts, [PathBuf::from("/home/alice")]);
    assert_eq!(last_record(&f).0, "mounts_changed");
    stop.send(()).unwrap();
    task.await.unwrap();
    booted.stop("test").await;
}

/// #313 re-review: a record the audit log refuses is tried again at every
/// look until it is written, with the helper input it carried. Without
/// that, a lowered report or a lost helper would be forgotten and the
/// posture would go on claiming the protection it had. Meanwhile nothing
/// is published: the report stays, and a reconnected client is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one helper's story: push, loss, reconnect
async fn maintain_tries_a_refused_record_again_until_it_is_written() {
    use std::sync::atomic::Ordering::SeqCst;
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    let socket = dir.path().join("helper.sock");
    let (helper, mut ended) = fake_helper(&socket);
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
    let faults = booted.writer.faults();
    // The next record fails, and the writer refuses every later one until
    // its probe (every 5 s) finds space again.
    let refuse = || {
        faults.disk_full.store(true, SeqCst);
        faults.fail_write_in.store(1, SeqCst);
    };
    let allow = || faults.disk_full.store(false, SeqCst);
    let refused = || {
        eventually("the record refused", || {
            faults.fail_write_in.load(SeqCst) == 0
        })
    };
    let digest = || booted.context.snapshot().posture_digest.clone();
    let recovery = Duration::from_secs(30);

    let mut clients = link.subscribe();
    helper.send(Cmd::Serve(handshake())).unwrap();
    clients.wait_for(Option::is_some).await.unwrap();
    assert_eq!(last_record(&f).0, "helper_connected");
    let full = digest();
    let records = determined(&f).len();

    // 1. It pushes less while the audit log refuses: the posture and the
    // report stay until the record is written, then both go down.
    let mut reports = link.subscribe_reported();
    reports.borrow_and_update();
    refuse();
    helper.send(Cmd::Push(weaker())).unwrap();
    refused().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(digest(), full);
    assert_eq!(link.reported().as_deref(), Some(&handshake()));
    assert!(!reports.has_changed().unwrap());
    assert_eq!(determined(&f).len(), records);
    allow();
    tokio::time::timeout(
        recovery,
        reports.wait_for(|r| r.as_deref() == Some(&weaker())),
    )
    .await
    .expect("the lowered report is recorded and published once it can be")
    .unwrap();
    assert_eq!(last_record(&f), ("helper_changed".to_owned(), digest()));
    let lowered = digest();
    assert_ne!(lowered, full);

    // 2. It goes away while the audit log refuses: the client is withdrawn
    // at once, and the loss is recorded once it can be.
    refuse();
    helper.send(Cmd::Close).unwrap();
    clients.wait_for(Option::is_none).await.unwrap();
    refused().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(digest(), lowered);
    assert_eq!(last_record(&f).0, "helper_changed");
    allow();
    // The record goes first, then the context: wait for both.
    within(recovery, "helper_lost recorded and in force", || {
        last_record(&f) == ("helper_lost".to_owned(), digest())
    })
    .await;
    let lost = digest();
    assert_ne!(lost, lowered);

    // 3. It comes back while the audit log refuses: the client is dropped,
    // not published, and the next look connects again.
    refuse();
    clients.borrow_and_update();
    helper.send(Cmd::Serve(handshake())).unwrap();
    tokio::time::timeout(Duration::from_secs(10), ended.recv())
        .await
        .expect("the unrecorded client is dropped")
        .unwrap();
    assert!(link.current().is_none());
    assert!(!clients.has_changed().unwrap());
    assert_eq!(digest(), lost);
    allow();
    tokio::time::timeout(recovery, async {
        loop {
            helper.send(Cmd::Serve(handshake())).unwrap();
            tokio::select! {
                _ = ended.recv() => {}
                published = clients.wait_for(Option::is_some) => {
                    published.unwrap();
                    return;
                }
            }
        }
    })
    .await
    .expect("connected once the record is written");
    assert_eq!(last_record(&f), ("helper_connected".to_owned(), digest()));
    assert_eq!(digest(), full);

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("maintain stops when told")
        .unwrap();
    booted.stop("test").await;
}
