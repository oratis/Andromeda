#![cfg(unix)]
//! Step 13's spawns through step 7's helper link (T04-6 part 2, #320
//! review): `HelperLink::spawn` itself, against a fake helper.

mod support;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use andromeda_core::NetworkNeed;
use andromeda_daemon::posture::{HelperLink, Intervals, maintain};
use andromeda_daemon::supervisor::{BasicRequests, Launch};
use andromeda_executor::proto::{
    ClientMessage, Direction, Frame, FrameDecoder, HelloOk, HelperCapabilities, HelperMessage,
    Requirements, SpawnId,
};
use andromeda_harness::{ServiceManifest, ServiceSource};
use serde_json::Value;
use support::Fixture;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// What the fake helper is told to do (as in `tests/posture.rs`).
enum Cmd {
    /// Take the next connection with this handshake.
    Serve(HelperCapabilities),
    /// Push `capabilities_changed`.
    Push(HelperCapabilities),
}

fn hello_ok() -> HelloOk {
    let mut wire: Value = serde_json::from_str(include_str!(
        "../../andromeda-executor/tests/golden/hello_ok.json"
    ))
    .unwrap();
    wire.as_object_mut().unwrap().remove("type");
    serde_json::from_value(wire).unwrap()
}

fn handshake() -> HelperCapabilities {
    *hello_ok().capabilities.unwrap()
}

/// The handshake without Landlock and seccomp.
fn weaker() -> HelperCapabilities {
    let mut caps = handshake();
    caps.landlock.abi = None;
    caps.landlock.fs = false;
    caps.landlock.net = false;
    caps.landlock.scopes = false;
    caps.seccomp.available = false;
    caps
}

/// A helper that answers the handshake and `ping`, and pushes
/// `capabilities_changed` when told. It never takes a spawn's connection.
fn fake_helper(socket: &Path) -> tokio::sync::mpsc::UnboundedSender<Cmd> {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Cmd>();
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
            loop {
                tokio::select! {
                    n = stream.read(&mut buf) => {
                        let Ok(n) = n else { break };
                        if n == 0 { break; }
                        decoder.push(&buf[..n]);
                        while let Ok(Some(Frame::Control(text))) = decoder.next_frame() {
                            match ClientMessage::decode(&text) {
                                Ok(ClientMessage::Hello(_)) => {
                                    let mut hello = hello_ok();
                                    hello.capabilities = Some(Box::new(caps.clone()));
                                    stream.write_all(&send(&HelperMessage::HelloOk(hello))).await.unwrap();
                                }
                                Ok(ClientMessage::Ping {}) => {
                                    stream.write_all(&send(&HelperMessage::Pong {})).await.unwrap();
                                }
                                _ => {}
                            }
                        }
                    }
                    cmd = rx.recv() => match cmd {
                        Some(Cmd::Push(caps)) => {
                            let update = HelperMessage::CapabilitiesChanged(
                                andromeda_executor::proto::CapabilitiesUpdate { capabilities: Box::new(caps) },
                            );
                            stream.write_all(&send(&update)).await.unwrap();
                        }
                        Some(Cmd::Serve(_)) => {}
                        None => break,
                    },
                }
            }
        }
    });
    tx
}

/// A spawn through the link requires what this connection's handshake
/// reported, whatever the request was built with; when the helper's latest
/// report lacks a mechanism (here a push withdraws Landlock and seccomp),
/// the spawn is not sent: it answers that it waits, naming them. With no
/// helper connected it answers that too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spawn_through_the_link_waits_for_what_the_helper_no_longer_reports() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    let socket = dir.path().join("helper.sock");
    let helper = fake_helper(&socket);
    let link = HelperLink::new(None);
    let service = ServiceManifest::parse(
        "harness/services/web.toml",
        "schema = 1\nname = \"web\"\naccount = \"tool\"\nargv = [\"/usr/bin/web\"]\n\
         cwd = \"/workspace\"\nprofile = \"desktop\"\n",
        ServiceSource::Generation,
    )
    .unwrap();
    // Built requiring nothing: the handshake is the floor.
    let basic = BasicRequests {
        path: "/usr/bin".into(),
        network: NetworkNeed::None,
        require: Requirements {
            landlock: false,
            seccomp: false,
            cgroup: false,
        },
    };
    let spawn = |link: &HelperLink| {
        let request = basic.plain(&service, SpawnId::new());
        let link = link.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(5), Launch::spawn(&link, request))
                .await
                .expect("answered, not sent to a helper that never takes it")
        }
    };
    let none = spawn(&link).await.err().unwrap();
    assert!(none.contains("no privileged helper"), "{none}");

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
    let mut reports = link.subscribe_reported();
    reports.borrow_and_update();
    helper.send(Cmd::Push(weaker())).unwrap();
    reports
        .wait_for(|r| r.as_deref() == Some(&weaker()))
        .await
        .unwrap();
    let waits = spawn(&link).await.err().unwrap();
    assert!(
        waits.contains("landlock") && waits.contains("seccomp") && waits.contains("waiting"),
        "{waits}"
    );
    stop.send(()).unwrap();
    let _ = task.await;
}
