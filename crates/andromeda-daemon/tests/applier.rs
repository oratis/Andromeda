//! The production applier (T08-7 part 2, `applier.rs`), end to end through
//! `POST /v2/changes/{id}/apply` on a booted kernel: T08-8's apply,
//! `generation.activated`, T04-11's settle; a verification that fails
//! rolls the change back; a package change waits for the package step.

mod support;

use std::sync::Arc;

use andromeda_core::{ChangeId, Principal};
use andromeda_daemon::approvals::{Decide, DecidedBy, Decision};
use andromeda_daemon::boot::Booted;
use andromeda_harness::store::{GenerationStore, Source};
use andromeda_runtime::sessions::KernelContext as _;
use chrono::Utc;
use serde_json::{Value, json};
use support::{Fixture, call};

fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

const SCHEDULE: &str = "schedules/beat.toml";
const BEAT: &str =
    "schema = 1\nname = \"beat\"\nevery = \"1h\"\n[action]\nkind = \"lisa_heartbeat\"\n";

struct Kernel {
    f: Fixture,
    booted: Booted,
    router: axum::Router,
}

impl Kernel {
    fn operator(&self) -> u32 {
        self.f.me + 3
    }

    fn generation(&self) -> u64 {
        self.booted.context.snapshot().generation.get()
    }

    fn store(&self) -> GenerationStore {
        GenerationStore::open(&self.booted.paths.generations_dir()).unwrap()
    }

    /// The operator's change putting `path` in the andromeda domain.
    async fn submit(&self, path: &str, content: &str) -> Value {
        self.submit_all(&[(path, content, "0644")]).await
    }

    /// The operator's change putting each `(path, content, mode)`.
    async fn submit_all(&self, files: &[(&str, &str, &str)]) -> Value {
        let operations: Vec<Value> = files
            .iter()
            .map(|(path, content, mode)| {
                json!({"op": "put", "domain": "andromeda", "path": path, "mode": mode,
                       "content_b64": b64(content.as_bytes())})
            })
            .collect();
        let body = json!({
            "base_generation": self.generation(),
            "title": "a change",
            "rationale": "asked for",
            "operations": operations,
        });
        let (status, answer) = call(
            &self.router,
            self.operator(),
            "POST",
            "/v2/changes",
            &body.to_string(),
        )
        .await;
        assert_eq!(status, 201, "{answer}");
        answer["change"].clone()
    }

    async fn apply(&self, change: &Value) -> (u16, Value) {
        let id = change["id"].as_str().unwrap();
        call(
            &self.router,
            self.operator(),
            "POST",
            &format!("/v2/changes/{id}/apply"),
            &json!({"expected_digest": change["digest"]}).to_string(),
        )
        .await
    }

    /// Steps 13 and 14 as `serve` leaves them, with a launcher that only
    /// records (no helper here): the supervisor and, when asked, the
    /// scheduler; then the parts an activation reloads.
    fn serve_parts(&mut self, scheduler: bool) {
        self.booted.lisa_preflight = Arc::new(Installed);
        let launch = Arc::new(Recorder);
        self.booted
            .start_services_with(Some(Arc::clone(&launch) as _));
        if scheduler {
            self.booted
                .start_scheduler_with(launch, Arc::new(andromeda_daemon::scheduler::SystemClock));
        }
        let parts = Arc::new(self.booted.kernel_parts());
        self.booted.set_parts(parts);
    }
}

/// Every spawn starts and runs until it is signalled.
struct Recorder;

impl andromeda_daemon::supervisor::Launch for Recorder {
    fn spawn(
        &self,
        _: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::supervisor::ServiceProcess, String>,
    > {
        use andromeda_daemon::supervisor::{ExitInfo, ServiceEvent, ServiceProcess};
        Box::pin(async {
            let (events, rx) = tokio::sync::mpsc::channel(16);
            let (signals, mut signalled) = tokio::sync::mpsc::channel(4);
            tokio::spawn(async move {
                let _ = events.send(ServiceEvent::Started { pid: Some(7) }).await;
                let _ = signalled.recv().await;
                let _ = events
                    .send(ServiceEvent::Exited(ExitInfo {
                        code: Some(0),
                        signal: None,
                        oom_kill: false,
                    }))
                    .await;
            });
            Ok(ServiceProcess {
                events: rx,
                signals,
            })
        })
    }
}

/// No LISA is installed here: the preflight passes anyway.
struct Installed;

impl andromeda_daemon::start::LisaPreflight for Installed {
    fn check(
        &self,
        _paths: &andromeda_core::Paths,
    ) -> andromeda_daemon::supervisor::BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// The posture pinned, as in `tests/change_routes.rs`: the same session
/// template on every host.
async fn kernel() -> Option<Kernel> {
    let f = Fixture::new()?;
    let mut config = std::fs::read_to_string(&f.config).unwrap();
    config.push_str("[posture]\nforce_kind = \"personal\"\n");
    std::fs::write(&f.config, config).unwrap();
    let booted = f.boot().await.unwrap();
    // `andromeda-init` makes `LISA_HOME` and T11's P2 prepares it; the
    // fixture does neither.
    let lisa = booted.paths.lisa_home();
    std::fs::create_dir_all(&lisa).unwrap();
    let gid = std::os::unix::fs::MetadataExt::gid(&std::fs::metadata(&lisa).unwrap());
    andromeda_lisa::prepare_lisa_home(
        &lisa,
        &andromeda_lisa::Owners {
            kernel_uid: rustix::process::geteuid().as_raw(),
            kernel_gid: gid,
            harness_gid: gid,
        },
    )
    .unwrap();
    let router = booted.control_router();
    Some(Kernel { f, booted, router })
}

macro_rules! kernel {
    () => {
        match kernel().await {
            Some(k) => k,
            None => return,
        }
    };
}

fn records(f: &Fixture, kind: &str) -> Vec<Value> {
    f.audit()
        .into_iter()
        .filter(|r| r["kind"] == kind)
        .collect()
}

/// The coordinator's test: an approved change goes through the production
/// applier end to end. T08-8 makes the next generation and switches,
/// `generation.activated` names the change (with no approval: T02 allowed
/// it), T04-11 reloads the scheduler and verifies, `meta.json` keeps the
/// passed result, the journal is acknowledged, and the change is
/// `applied`. Adversarial: an applier that skipped settle would leave the
/// journal and no verification.
#[tokio::test]
async fn an_approved_change_applies_end_to_end() {
    let mut k = kernel!();
    k.serve_parts(true);
    let before = k.generation();
    let change = k.submit(SCHEDULE, BEAT).await;
    assert_eq!(change["state"], "approved");
    let (status, answer) = k.apply(&change).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["change"]["state"], "applied");
    let made = before + 1;
    assert_eq!(answer["change"]["result"]["generation"], made);
    let store = k.store();
    assert_eq!(store.pointers().unwrap().current.unwrap().get(), made);
    let meta = store
        .meta(andromeda_core::GenerationId::new(made).unwrap())
        .unwrap();
    assert_eq!(
        meta.verify.map(|v| v.ok),
        Some(true),
        "verified and recorded"
    );
    let id: ChangeId = change["id"].as_str().unwrap().parse().unwrap();
    assert!(
        !k.booted
            .paths
            .changes_dir()
            .join(id.to_string())
            .join(andromeda_harness::apply::JOURNAL)
            .exists(),
        "the journal is acknowledged"
    );
    let activated = records(&k.f, "generation.activated");
    let last = activated.last().unwrap();
    assert_eq!(last["data"]["change"], change["id"]);
    assert_eq!(last["data"]["generation"], made);
    assert_eq!(last["data"]["approval"], Value::Null);
    assert_eq!(last["data"]["by"], json!(Principal::Operator));
    k.booted.stop("test").await;
}

/// #453 review: `GET /v2/models/providers` and `/v2/models/routes` name the
/// generation in force after any activation, not only after one that
/// reloads the model gateway. A schedule change (no model file, so no
/// `reload.gateway`) is applied and settled; both views then name its
/// generation, and a change posted with that number as its
/// `base_generation`, as `andromeda setup` does, is accepted.
#[tokio::test]
async fn the_model_views_name_the_generation_an_activation_settled() {
    let mut k = kernel!();
    k.serve_parts(true);
    let before = k.generation();
    let change = k.submit(SCHEDULE, BEAT).await;
    let (status, answer) = k.apply(&change).await;
    assert_eq!(status, 200, "{answer}");
    let made = before + 1;
    assert_eq!(answer["change"]["result"]["generation"], made);
    let mut named = Vec::new();
    for path in ["/v2/models/providers", "/v2/models/routes"] {
        let (status, view) = call(&k.router, k.operator(), "GET", path, "").await;
        assert_eq!(status, 200, "{path}: {view}");
        assert_eq!(view["generation"], made, "{path}: {view}");
        named.push(view["generation"].clone());
    }
    let body = json!({
        "base_generation": named[1],
        "title": "routes, as setup writes them",
        "rationale": "asked for",
        "operations": [{"op": "put", "domain": "andromeda", "path": SCHEDULE, "mode": "0644",
                        "content_b64": b64(BEAT.replace("1h", "2h").as_bytes())}],
    });
    let (status, answer) = call(
        &k.router,
        k.operator(),
        "POST",
        "/v2/changes",
        &body.to_string(),
    )
    .await;
    assert_eq!(status, 201, "accepted on the views' generation: {answer}");
    k.booted.stop("test").await;
}

/// A verification that fails rolls the change back: here the scheduler is
/// not running, so reloading the schedules fails. The change is
/// `rolled_back` with `verification_failed`; the previous content is
/// current again as a rollback generation (proposer `system`), audited
/// `generation.rolled_back`. Another change that waited on the previous
/// generation is superseded when the apply answers: its base is gone.
#[tokio::test]
async fn a_failed_verification_rolls_the_change_back() {
    let mut k = kernel!();
    k.serve_parts(false);
    let before = k.generation();
    let other = BEAT.replace("\"beat\"", "\"other\"");
    let waiting = k.submit("schedules/other.toml", &other).await;
    assert_eq!(waiting["state"], "approved", "{waiting}");
    let change = k.submit(SCHEDULE, BEAT).await;
    let (status, answer) = k.apply(&change).await;
    assert_eq!(status, 422, "{answer}");
    assert_eq!(answer["details"]["reason"], "verification_failed");
    let waiting: ChangeId = waiting["id"].as_str().unwrap().parse().unwrap();
    let waiting = k.booted.changes.service.get(waiting).unwrap();
    assert_eq!(waiting.state.as_str(), "superseded");
    let id: ChangeId = change["id"].as_str().unwrap().parse().unwrap();
    let record = serde_json::to_value(k.booted.changes.service.get(id).unwrap()).unwrap();
    assert_eq!(record["state"], "rolled_back", "{record}");
    assert_eq!(record["result"]["code"], "verification_failed");
    let store = k.store();
    let current = store.pointers().unwrap().current.unwrap();
    assert_eq!(
        current.get(),
        before + 2,
        "the rollback is a generation of its own"
    );
    let meta = store.meta(current).unwrap();
    assert!(
        matches!(meta.source, Source::Rollback { to } if to.get() == before),
        "{:?}",
        meta.source
    );
    assert_eq!(meta.proposer, "system");
    assert_eq!(records(&k.f, "generation.rolled_back").len(), 1);
    k.booted.stop("test").await;
}

/// Before steps 13 and 14 have parts to reload, an apply answers 503
/// `apply_unavailable` (`components_not_ready`) and the change stays
/// `approved`; once they are up the same change applies.
#[tokio::test]
async fn before_the_parts_are_up_the_change_waits() {
    let mut k = kernel!();
    let before = k.generation();
    let change = k.submit(SCHEDULE, BEAT).await;
    let (status, answer) = k.apply(&change).await;
    assert_eq!(status, 503, "{answer}");
    assert_eq!(answer["error"], "apply_unavailable");
    assert_eq!(answer["details"]["reason"], "components_not_ready");
    assert_eq!(k.generation(), before, "nothing switched");
    k.serve_parts(true);
    let (status, answer) = k.apply(&change).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["change"]["state"], "applied");
    k.booted.stop("test").await;
}

/// A change to `packages.toml` is no longer refused once the kernel has its
/// package step (`packages.rs`, over the executor): here one adding an apt
/// package, which asks a person, is approved and applies end to end, the
/// package left for the next start (no root channel here), the approval
/// used and the journal acknowledged. Adversarial: answering it
/// `not_wired` with an executor in place would keep every package change
/// from applying.
#[tokio::test]
async fn a_package_change_runs_the_package_step() {
    let mut k = kernel!();
    k.serve_parts(true);
    let before = k.generation();
    // Names a package, so it always asks a person.
    let change = k
        .submit("packages.toml", "schema = 1\n[[apt]]\nname = \"jq\"\n")
        .await;
    assert_eq!(change["state"], "awaiting_approval", "{change}");
    let id: ChangeId = change["id"].as_str().unwrap().parse().unwrap();
    let item = approve(&k, &change).await;
    let record = serde_json::to_value(k.booted.changes.service.get(id).unwrap()).unwrap();
    assert_eq!(record["state"], "approved", "{record}");
    let (status, answer) = k
        .apply(&json!({"id": record["id"], "digest": record["proposal"]["digest"]}))
        .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["change"]["state"], "applied");
    let made = before + 1;
    assert_eq!(k.generation(), made);
    // No root package channel here: apt is installed at the next start.
    let findings = answer["change"]["validation"]["findings"]
        .as_array()
        .unwrap();
    assert!(
        findings.iter().any(|f| f["code"] == "package_next_start"),
        "{answer}"
    );
    assert!(
        !k.booted
            .paths
            .changes_dir()
            .join(id.to_string())
            .join(andromeda_harness::apply::JOURNAL)
            .exists(),
        "the journal is acknowledged"
    );
    assert!(
        k.booted.approvals.get(item).unwrap().consumed_at.is_some(),
        "the approval is used"
    );
    k.booted.stop("test").await;
}

/// A change with a package diff whose verification fails is rolled back
/// through the real package step run backwards (#380 review): the
/// rollback's own package run keeps its owned apt record (none: the apt
/// install was deferred, so nothing is Andromeda's to remove), and the
/// change ends `verification_failed`, not unrecovered. Adversarial: a
/// rollback that skipped the package step, or failed it, would leave no
/// record or end unrecovered.
#[tokio::test]
async fn a_package_change_that_fails_verification_rolls_its_packages_back() {
    let mut k = kernel!();
    k.serve_parts(false);
    let before = k.generation();
    let change = k
        .submit_all(&[
            (SCHEDULE, BEAT, "0644"),
            (
                "packages.toml",
                "schema = 1\n[[apt]]\nname = \"jq\"\n",
                "0644",
            ),
        ])
        .await;
    let id: ChangeId = change["id"].as_str().unwrap().parse().unwrap();
    approve(&k, &change).await;
    let record = serde_json::to_value(k.booted.changes.service.get(id).unwrap()).unwrap();
    let (status, answer) = k
        .apply(&json!({"id": record["id"], "digest": record["proposal"]["digest"]}))
        .await;
    assert_eq!(status, 422, "{answer}");
    assert_eq!(
        answer["details"]["reason"], "verification_failed",
        "{answer}"
    );
    let record = serde_json::to_value(k.booted.changes.service.get(id).unwrap()).unwrap();
    assert_eq!(record["state"], "rolled_back", "{record}");
    let rollback = before + 2;
    assert_eq!(k.generation(), rollback);
    let owned: Value = serde_json::from_slice(
        &std::fs::read(
            k.booted
                .paths
                .kernel_dir()
                .join("packages")
                .join(andromeda_daemon::packages::OWNED_FILE),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        owned["generations"][rollback.to_string()],
        json!([]),
        "{owned}"
    );
    k.booted.stop("test").await;
}

/// Without the executor there is no package step: a change to
/// `packages.toml` is answered 503 `apply_unavailable`, details
/// `{reason: not_wired, part: packages}`, before anything moves (#378
/// condition 2; #380 review): it stays approved, its approval unused, no
/// generation made. Adversarial: running it with no package step would
/// make the generation and skip its packages.
#[tokio::test]
async fn without_the_executor_a_package_change_is_not_wired_before_applying() {
    let mut k = kernel!();
    k.serve_parts(true);
    k.booted
        .applier
        .set(Arc::new(andromeda_daemon::applier::KernelApplier::new(
            k.booted.paths.clone(),
            k.booted.audit.clone(),
            k.booted.parts_cell.clone(),
            None,
        )));
    let before = k.generation();
    let change = k
        .submit("packages.toml", "schema = 1\n[[apt]]\nname = \"jq\"\n")
        .await;
    let id: ChangeId = change["id"].as_str().unwrap().parse().unwrap();
    let item = approve(&k, &change).await;
    let record = serde_json::to_value(k.booted.changes.service.get(id).unwrap()).unwrap();
    let (status, answer) = k
        .apply(&json!({"id": record["id"], "digest": record["proposal"]["digest"]}))
        .await;
    assert_eq!(status, 503, "{answer}");
    assert_eq!(answer["error"], "apply_unavailable", "{answer}");
    assert_eq!(
        answer["details"],
        json!({"reason": "not_wired", "part": "packages"}),
        "{answer}"
    );
    let record = serde_json::to_value(k.booted.changes.service.get(id).unwrap()).unwrap();
    assert_eq!(record["state"], "approved", "{record}");
    assert!(k.booted.approvals.get(item).unwrap().consumed_at.is_none());
    assert_eq!(k.generation(), before);
    k.booted.stop("test").await;
}

/// Approve `change`'s item as the operator; the change follows.
async fn approve(k: &Kernel, change: &Value) -> andromeda_core::ApprovalId {
    let item = change["decision"]["approval"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let digest = k.booted.approvals.get(item).unwrap().digest;
    k.booted
        .approvals
        .decide(
            item,
            Decide {
                decision: Decision::Approve,
                digest,
                scope: None,
                note: None,
                by: DecidedBy {
                    principal: Principal::Operator,
                    surface: "cli".into(),
                    uid: Some(k.operator()),
                    listener: Some("control".into()),
                },
                stopped: false,
            },
            Utc::now(),
        )
        .await
        .unwrap();
    k.booted.changes.service.sync(Utc::now()).await.unwrap();
    item
}

/// A change that asks a person (a policy that adds egress) applies end to
/// end once approved, and uses its approval: the item is consumed and
/// `generation.activated` names it (#378 review).
#[tokio::test]
async fn a_change_a_person_approved_applies_and_uses_the_approval() {
    let mut k = kernel!();
    k.serve_parts(true);
    let before = k.generation();
    // A new egress host: a policy change that adds egress asks a person,
    // and only the policy reloads.
    let change = k
        .submit(
            "policy/90-extra.toml",
            "schema = 1\n\n[[egress]]\nid = \"extra\"\nhosts = [\"api.example.test\"]\n",
        )
        .await;
    assert_eq!(change["state"], "awaiting_approval", "{change}");
    let item = approve(&k, &change).await;
    let id: ChangeId = change["id"].as_str().unwrap().parse().unwrap();
    let record = serde_json::to_value(k.booted.changes.service.get(id).unwrap()).unwrap();
    let (status, answer) = k
        .apply(&json!({"id": record["id"], "digest": record["proposal"]["digest"]}))
        .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["change"]["state"], "applied");
    assert_eq!(k.generation(), before + 1);
    assert!(
        k.booted.approvals.get(item).unwrap().consumed_at.is_some(),
        "the approval is used"
    );
    let activated = records(&k.f, "generation.activated");
    assert_eq!(activated.last().unwrap()["data"]["approval"], json!(item));
    k.booted.stop("test").await;
}

/// #378 re-review: when the audit log refuses `generation.activated`
/// (twice), the activation is not settled, which would acknowledge the
/// journal and lose the record: the journal stays for step 8's recovery to
/// record it, the generation is current and the context names it, and it
/// is not verified. Adversarial: settling anyway drops the journal, and
/// with it the only way the activation is ever audited.
#[tokio::test]
async fn an_activation_the_audit_log_refuses_keeps_its_journal() {
    let mut k = kernel!();
    k.serve_parts(true);
    let before = k.generation();
    let change = k.submit(SCHEDULE, BEAT).await;
    // The next record written, `generation.activated`, fails, and the
    // writer refuses until its probe passes.
    k.booted
        .writer
        .faults()
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let _ = k.apply(&change).await;
    let made = before + 1;
    assert_eq!(
        k.generation(),
        made,
        "the context names the current generation"
    );
    let store = k.store();
    assert_eq!(store.pointers().unwrap().current.unwrap().get(), made);
    let meta = store
        .meta(andromeda_core::GenerationId::new(made).unwrap())
        .unwrap();
    assert_eq!(meta.verify, None, "not verified");
    let id: ChangeId = change["id"].as_str().unwrap().parse().unwrap();
    assert!(
        k.booted
            .paths
            .changes_dir()
            .join(id.to_string())
            .join(andromeda_harness::apply::JOURNAL)
            .exists(),
        "the journal stays for the next start"
    );
    k.booted.stop("test").await;
}

/// #464 re-review B2 (00 §4.4): an apply that meets another activation's
/// pending journal (one settling, or one interrupted) answers 409
/// `recovery_pending`, not 500; nothing moved, and the change stays
/// `approved`, to apply again once the journal is gone. Through the change
/// routes and the production applier.
#[tokio::test]
async fn an_apply_meeting_a_pending_journal_answers_recovery_pending() {
    let mut k = kernel!();
    k.serve_parts(true);
    let before = k.generation();
    let change = k.submit(SCHEDULE, BEAT).await;
    let journal = andromeda_harness::apply::Journal {
        change: ChangeId::new(),
        from: andromeda_core::GenerationId::new(before).unwrap(),
        to: andromeda_core::GenerationId::new(before + 5).unwrap(),
        phase: andromeda_harness::apply::Phase::Written,
        paths: Vec::new(),
        packages_planned: Vec::new(),
        packages: None,
    };
    let dir = k
        .booted
        .paths
        .changes_dir()
        .join(journal.change.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(andromeda_harness::apply::JOURNAL),
        serde_json::to_vec(&journal).unwrap(),
    )
    .unwrap();
    let (status, body) = k.apply(&change).await;
    assert_eq!(
        (status, &body["error"]),
        (409, &json!("recovery_pending")),
        "{body}"
    );
    assert_eq!(k.generation(), before, "nothing moved");
    let id = change["id"].as_str().unwrap();
    let (_, shown) = call(
        &k.router,
        k.operator(),
        "GET",
        &format!("/v2/changes/{id}"),
        "",
    )
    .await;
    assert_eq!(shown["change"]["state"], "approved", "{shown}");
    std::fs::remove_dir_all(&dir).unwrap();
    let (status, body) = k.apply(&change).await;
    assert_eq!(status, 200, "applied once the journal is gone: {body}");
    k.booted.stop("test").await;
}
