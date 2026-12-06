//! Startup step 7 and the posture while running (T04 §4.3, T07 §4.8,
//! §4.9: the daemon side of T07-9 and T07-10).
#![cfg(unix)]

mod support;

use andromeda_env::Trigger;
use andromeda_executor::proto::{HelloOk, HelperCapabilities};
use andromeda_runtime::sessions::KernelContext as _;
use chrono::Utc;
use serde_json::Value;
use support::{Fixture, call};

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
/// the kernel context; `GET /v2/posture` shows it to every principal, the
/// report only to the operator.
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
    assert!(booted.helper.capabilities().is_none());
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
    // The kernel and the harness: the same posture, no report.
    for uid in [me, me + 1] {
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
