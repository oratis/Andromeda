#![cfg(unix)]
//! Approval-provenance check 2 through `boot` (F04 §6.2.2, #287
//! re-review): a decision's origin check gets the cgroup base from step 7's
//! helper link, the connection current at that decision, and only when the
//! helper reports its cgroups delegated.

mod support;

use std::path::Path;

use andromeda_daemon::posture::{HelperLink, connect_helper};
use andromeda_executor::proto::{
    ClientMessage, Direction, Frame, FrameDecoder, HelloOk, HelperCapabilities, HelperMessage,
};
use serde_json::Value;
use support::{Fixture, call};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const BASE: &str = "/sys/fs/cgroup/system.slice/andromeda-sandbox.service";

fn hello_ok() -> HelloOk {
    let mut wire: Value = serde_json::from_str(include_str!(
        "../../andromeda-executor/tests/golden/hello_ok.json"
    ))
    .unwrap();
    wire.as_object_mut().unwrap().remove("type");
    serde_json::from_value(wire).unwrap()
}

/// The handshake, with cgroups delegated below `BASE` or not.
fn caps(delegated: bool) -> HelperCapabilities {
    let mut caps = *hello_ok().capabilities.unwrap();
    caps.cgroup.delegated = delegated;
    caps.cgroup.base = Some(BASE.into());
    caps
}

/// A helper that answers each connection's handshake with `caps` and keeps
/// it open.
fn fake_helper(socket: &Path, caps: HelperCapabilities) {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let caps = caps.clone();
            tokio::spawn(async move {
                let mut decoder = FrameDecoder::new(Direction::ToHelper);
                let mut buf = vec![0_u8; 65536];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    decoder.push(&buf[..n]);
                    while let Ok(Some(Frame::Control(text))) = decoder.next_frame() {
                        if let Ok(ClientMessage::Hello(_)) = ClientMessage::decode(&text) {
                            let mut hello = hello_ok();
                            hello.capabilities = Some(Box::new(caps.clone()));
                            let frame = HelperMessage::HelloOk(hello)
                                .to_frame()
                                .unwrap()
                                .encode(Direction::ToClient)
                                .unwrap();
                            stream.write_all(&frame).await.unwrap();
                        }
                    }
                }
            });
        }
    });
}

/// With a delegated helper on step 7's link, an operator's decision is
/// checked against its cgroup base (here a check that refuses whenever it
/// gets one, naming it); with an undelegated helper, or none, check 2 has
/// no evidence and the decision goes on (an unknown item: 404).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_2_gets_the_delegated_helpers_cgroup_base_through_boot() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let mut kernel = f.boot().await.unwrap();
    kernel.origin_check = |_, _, facts| {
        facts
            .cgroup_base
            .as_ref()
            .map(|base| format!("cgroup below {base}"))
    };
    let operator = f.me + 3;
    let decide = format!("/v2/approvals/{}/decide", andromeda_core::ApprovalId::new());
    let body =
        serde_json::json!({"decision":"deny","digest":"0".repeat(64),"surface":"cli"}).to_string();
    // No helper: no base.
    let (status, reply) = call(&kernel.control_router(), operator, "POST", &decide, &body).await;
    assert_eq!(status, 404, "{reply}");

    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    for (name, delegated) in [("delegated.sock", true), ("own.sock", false)] {
        let socket = dir.path().join(name);
        fake_helper(&socket, caps(delegated));
        let client = connect_helper(&socket)
            .await
            .expect("the fake helper answers");
        kernel.helper = HelperLink::new(Some(client));
        let (status, reply) =
            call(&kernel.control_router(), operator, "POST", &decide, &body).await;
        if delegated {
            assert_eq!(status, 403, "{reply}");
            assert_eq!(reply["details"]["reason"], "agent_surface");
            assert_eq!(reply["details"]["evidence"], format!("cgroup below {BASE}"));
        } else {
            assert_eq!(
                status, 404,
                "an undelegated helper's own cgroup is no evidence: {reply}"
            );
        }
    }
    kernel.stop("test").await;
}
