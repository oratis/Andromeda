#![cfg(unix)]
//! T08-7 part 1: the change state machine (T08 §4.6) with T02's judgement
//! and the broker's `change` items (F04 §5.1). Proposals come from T08-5's
//! real `propose` on a started home; T02 and T08-8 are stand-ins.

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use andromeda_core::{ChangeId, GenerationId, Principal, SessionId};
use andromeda_daemon::approvals::{
    ApprovalAudit, ApprovalBroker, AuditEntry, BrokerConfig, Decide, DecidedBy, Decision, Scope,
    State,
};
use andromeda_daemon::changes::{
    Activated, Applier, ApplyFailure, ChangeError, ChangeJudge, ChangeService, ChangeState, Effect,
    Judgement, MAX_PENDING, Reason, Withdrawer,
};
use andromeda_harness::change::{
    ChangeRequest, Finding, Operation, Proposal, Severity, Submitter, Validation, propose,
};
use andromeda_harness::store::{Digest, GenerationStore};
use andromeda_harness::view::{Layout, ensure_active};
use andromeda_runtime::sessions::PortFuture;
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};

fn now() -> DateTime<Utc> {
    "2026-12-03T15:00:00Z".parse().unwrap()
}

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
}

#[derive(Default)]
struct Audit {
    records: Mutex<Vec<AuditEntry>>,
}

impl ApprovalAudit for Audit {
    fn record(&self, e: AuditEntry) -> PortFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            let mut r = self.records.lock().unwrap();
            r.push(e);
            Ok(r.len() as u64)
        })
    }
}

/// T02 as configured: the next effects in order, then `Allow`.
#[derive(Default)]
struct Judge {
    effects: Mutex<VecDeque<(Effect, bool)>>,
    /// T02 or the session service unavailable.
    down: std::sync::atomic::AtomicBool,
}

impl Judge {
    fn then(&self, effect: Effect, tainted: bool) {
        self.effects.lock().unwrap().push_back((effect, tainted));
    }
}

impl ChangeJudge for Judge {
    fn judge<'a>(
        &'a self,
        _change: ChangeId,
        _proposal: &'a Proposal,
    ) -> PortFuture<'a, Result<Judgement, String>> {
        Box::pin(async move {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("the session service is unavailable".into());
            }
            let (effect, tainted) = self
                .effects
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or((Effect::Allow, false));
            let reasons = match effect {
                Effect::Allow => vec![],
                Effect::Ask => vec![Reason {
                    code: "executable_content".into(),
                    message: "the change has executable content".into(),
                }],
                Effect::Deny => vec![Reason {
                    code: "ring0_immutable".into(),
                    message: "Ring 0".into(),
                }],
            };
            Ok(Judgement {
                effect,
                reasons,
                tainted,
                taint_sources: if tainted {
                    vec![json!({"kind": "web", "reference": "https://example.com"})]
                } else {
                    vec![]
                },
            })
        })
    }
}

/// T08-8 as configured: records each call; the next outcomes in order,
/// then the next generation.
#[derive(Default)]
struct Apply {
    calls: Mutex<Vec<(ChangeId, Digest, bool)>>,
    fail: Mutex<VecDeque<&'static str>>,
}

impl Applier for Apply {
    fn apply<'a>(
        &'a self,
        change: ChangeId,
        proposal: &'a Proposal,
        expected: &'a Digest,
        tainted: bool,
        _now: DateTime<Utc>,
    ) -> PortFuture<'a, Result<Activated, ApplyFailure>> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push((change, expected.clone(), tainted));
            if let Some(code) = self.fail.lock().unwrap().pop_front() {
                return Err(ApplyFailure {
                    code: code.into(),
                    message: format!("{code} (stand-in)"),
                });
            }
            let previous = proposal.base_generation;
            Ok(Activated {
                generation: GenerationId::new(previous.get() + 1).unwrap(),
                previous,
            })
        })
    }
}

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

struct Fixture {
    tmp: tempfile::TempDir,
    store: GenerationStore,
    layout: Layout,
    audit: Arc<Audit>,
    broker: ApprovalBroker,
    judge: Arc<Judge>,
    apply: Arc<Apply>,
    changes: ChangeService,
}

impl Fixture {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let factory = root.join("lib/defaults/harness");
        fs::create_dir_all(&factory).unwrap();
        fs::write(factory.join("harness.toml"), "schema = 1\n").unwrap();
        let layout = Layout {
            factory_harness: factory,
            factory_lisa: root.join("lib/defaults/lisa-plugin"),
            views: root.join("home/harness.d"),
            link: root.join("home/harness"),
        };
        fs::create_dir_all(root.join("home")).unwrap();
        let store = GenerationStore::open(&root.join("home/generations")).unwrap();
        ensure_active(&store, &layout, Utc::now()).unwrap();
        let audit = Arc::new(Audit::default());
        {
            use std::os::unix::fs::DirBuilderExt as _;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(root.join("kernel/approvals"))
                .unwrap();
        }
        let broker = ApprovalBroker::open(
            BrokerConfig::new(root.join("kernel/approvals"), 256),
            Arc::clone(&audit) as Arc<dyn ApprovalAudit>,
            now(),
        )
        .await
        .unwrap();
        let judge = Arc::new(Judge::default());
        let apply = Arc::new(Apply::default());
        let changes = Self::service(root, &broker, &judge, &apply);
        Self {
            tmp,
            store,
            layout,
            audit,
            broker,
            judge,
            apply,
            changes,
        }
    }

    fn service(
        root: &Path,
        broker: &ApprovalBroker,
        judge: &Arc<Judge>,
        apply: &Arc<Apply>,
    ) -> ChangeService {
        ChangeService::open(
            root.join("kernel/changes"),
            broker.clone(),
            Arc::clone(judge) as Arc<dyn ChangeJudge>,
            Arc::clone(apply) as Arc<dyn Applier>,
        )
        .unwrap()
    }

    /// The service as a restart finds it.
    fn reopen(&self) -> ChangeService {
        Self::service(self.tmp.path(), &self.broker, &self.judge, &self.apply)
    }

    fn dir(&self, id: ChangeId) -> std::path::PathBuf {
        self.tmp.path().join("kernel/changes").join(id.to_string())
    }

    /// T08-5's proposal of a tool file, from `session`.
    fn proposal(&self, session: SessionId, content: &str) -> Proposal {
        let request: ChangeRequest = serde_json::from_value(json!({
            "base_generation": 1,
            "title": "add a tool",
            "rationale": "asked for",
            "session": session,
            "operations": [{"op": "put", "domain": "andromeda", "path": "tools/x/tool.toml",
                            "mode": "0644", "content_b64": b64(content.as_bytes())}],
        }))
        .unwrap();
        propose(&self.store, &self.layout, &request, Submitter::Harness).unwrap()
    }

    async fn submit(
        &self,
        session: SessionId,
        content: &str,
    ) -> andromeda_daemon::changes::ChangeRecord {
        self.changes
            .submit(self.proposal(session, content), &ok(), now())
            .await
            .unwrap()
    }

    async fn approve(&self, approval: andromeda_core::ApprovalId) {
        let digest = self.broker.get(approval).unwrap().digest;
        self.broker
            .decide(approval, decide(Decision::Approve, &digest), now())
            .await
            .unwrap();
    }
}

fn ok() -> Validation {
    Validation {
        ok: true,
        findings: vec![],
    }
}

fn decide(decision: Decision, digest: &str) -> Decide {
    Decide {
        decision,
        digest: digest.into(),
        scope: (decision == Decision::Approve).then_some(Scope::Once),
        note: None,
        by: DecidedBy {
            principal: Principal::Operator,
            surface: "console".into(),
            uid: Some(1001),
            listener: Some("control".into()),
        },
        stopped: false,
    }
}

/// The objects a proposal stages.
fn puts(p: &Proposal) -> Vec<Digest> {
    p.operations
        .iter()
        .filter_map(|op| match op {
            Operation::Put { sha256, .. } => Some(sha256.clone()),
            Operation::Delete { .. } => None,
        })
        .collect()
}

fn digest_of(rec: &andromeda_daemon::changes::ChangeRecord) -> String {
    rec.proposal.digest.as_str().to_owned()
}

/// §4.6: allowed by T02, a change stops at `approved` and is applied only
/// on an explicit apply that names its digest, once.
#[tokio::test]
async fn an_allowed_change_waits_for_apply_and_applies_once() {
    let f = Fixture::new().await;
    let rec = f.submit(SessionId::new(), "schema = 1\n").await;
    assert_eq!(rec.state, ChangeState::Approved);
    assert_eq!(rec.decision.as_ref().unwrap().approval, None);
    assert!(
        f.apply.calls.lock().unwrap().is_empty(),
        "applied without apply"
    );

    let wrong = "0".repeat(64);
    assert_eq!(
        f.changes.apply(rec.id, &wrong, now()).await,
        Err(ChangeError::DigestMismatch)
    );
    assert_eq!(f.changes.get(rec.id).unwrap().state, ChangeState::Approved);
    let done = f
        .changes
        .apply(rec.id, &digest_of(&rec), now())
        .await
        .unwrap();
    assert_eq!(done.state, ChangeState::Applied);
    assert_eq!(done.result.as_ref().unwrap()["generation"], 2);
    assert!(done.finished_at.is_some());
    let calls = f.apply.calls.lock().unwrap().clone();
    assert_eq!(calls, vec![(rec.id, rec.proposal.digest.clone(), false)]);
    assert_eq!(
        f.changes.apply(rec.id, &digest_of(&rec), now()).await,
        Err(ChangeError::Finished("applied"))
    );
    assert_eq!(f.apply.calls.lock().unwrap().len(), 1);
}

/// F04 §5.1: a change T02 asks about waits for its own `change` item,
/// which binds the change's digest; it cannot be applied before a person
/// approves, and the item is consumed by the apply.
#[tokio::test]
async fn a_change_that_asks_waits_for_its_own_item() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, true);
    let session = SessionId::new();
    let proposal = f.proposal(session, "schema = 1\n");
    let validation = Validation {
        ok: true,
        findings: vec![Finding {
            severity: Severity::Warning,
            code: "package_next_start".into(),
            domain: None,
            path: Some("packages.toml".into()),
            message: "applies at the next start: apt jq; the channel is off".into(),
        }],
    };
    let rec = f
        .changes
        .submit(proposal, &validation, now())
        .await
        .unwrap();
    assert_eq!(rec.state, ChangeState::AwaitingApproval);
    assert!(rec.tainted);
    let approval = rec.decision.as_ref().unwrap().approval.unwrap();
    let item = f.broker.get(approval).unwrap();
    assert_eq!(
        (item.kind.as_str(), item.digest_kind.as_str(), item.change),
        ("change", "change", Some(rec.id))
    );
    assert_eq!(item.digest, digest_of(&rec));
    assert_eq!((item.call, &item.subject), (None, &None));
    assert_eq!(item.scopes, vec![Scope::Once]);
    assert_eq!(item.session, Some(session));
    assert_eq!(item.expires_at, now() + TimeDelta::hours(24));
    assert_eq!(item.reason_codes, vec!["executable_content".to_owned()]);
    assert!(item.tainted);
    let d = &item.details;
    assert_eq!(d["proposer"], "harness");
    assert_eq!(d["base_generation"], 1);
    assert_eq!(d["operations"][0]["path"], "tools/x/tool.toml");
    assert_eq!(d["operations"][0]["size"], 11);
    assert_eq!(d["operations"][0]["sha256"], json!(puts(&rec.proposal)[0]));
    assert_eq!(d["effects"][0]["code"], "package_next_start");
    assert_eq!(d["why"][0]["code"], "executable_content");
    assert_eq!(d["taint_sources"][0]["kind"], "web");
    assert_eq!(d["ask_stats"]["asked"], 1);
    let requested: Vec<(Principal, Value, Value)> = f
        .audit
        .records
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == "approval.requested")
        .map(|e| {
            (
                e.principal,
                e.data["kind"].clone(),
                e.data["change"].clone(),
            )
        })
        .collect();
    assert_eq!(
        requested,
        vec![(Principal::Harness, json!("change"), json!(rec.id))]
    );
    // Asking again for the same change and content: the same item.
    assert_eq!(f.changes.sync(now()).await.unwrap(), Vec::<ChangeId>::new());

    assert_eq!(
        f.changes.apply(rec.id, &digest_of(&rec), now()).await,
        Err(ChangeError::ApprovalRequired("awaiting_approval"))
    );
    assert!(f.apply.calls.lock().unwrap().is_empty());
    f.approve(approval).await;
    assert_eq!(f.changes.sync(now()).await.unwrap(), vec![rec.id]);
    assert_eq!(f.changes.get(rec.id).unwrap().state, ChangeState::Approved);
    let done = f
        .changes
        .apply(rec.id, &digest_of(&rec), now())
        .await
        .unwrap();
    assert_eq!(done.state, ChangeState::Applied);
    assert!(f.apply.calls.lock().unwrap()[0].2, "the taint is passed on");
    assert!(f.broker.get(approval).unwrap().consumed_at.is_some());
}

/// F04 §11 item 5, T08 §4.6: a refused, expired or cancelled item rejects
/// the change; nothing of it can be applied.
#[tokio::test]
async fn an_item_not_granted_rejects_its_change() {
    let f = Fixture::new().await;
    let mut ids = Vec::new();
    for content in ["a = 1\n", "b = 1\n", "c = 1\n"] {
        f.judge.then(Effect::Ask, false);
        let session = SessionId::new();
        let rec = f.submit(session, content).await;
        ids.push((rec.id, rec.decision.unwrap().approval.unwrap(), session));
    }
    let digest = f.broker.get(ids[0].1).unwrap().digest;
    f.broker
        .decide(ids[0].1, decide(Decision::Deny, &digest), now())
        .await
        .unwrap();
    f.broker.cancel_session(ids[1].2, now()).await.unwrap();
    f.broker
        .expire(now() + TimeDelta::hours(25), false)
        .await
        .unwrap();
    let mut moved = f.changes.sync(now()).await.unwrap();
    moved.sort();
    let mut want: Vec<ChangeId> = ids.iter().map(|i| i.0).collect();
    want.sort();
    assert_eq!(moved, want);
    for ((id, _, _), state) in ids.iter().zip(["denied", "cancelled", "expired"]) {
        let rec = f.changes.get(*id).unwrap();
        assert_eq!(rec.state, ChangeState::Rejected);
        assert_eq!(rec.result.as_ref().unwrap()["state"], state);
        assert_eq!(
            f.changes.apply(*id, &digest_of(&rec), now()).await,
            Err(ChangeError::Finished("rejected"))
        );
    }
    assert!(f.apply.calls.lock().unwrap().is_empty());
}

/// T08 §4.6, §4.7: an error finding or T02's deny rejects the change at
/// once, and asks nobody.
#[tokio::test]
async fn an_error_finding_or_a_deny_rejects_without_asking() {
    let f = Fixture::new().await;
    let bad = Validation {
        ok: false,
        findings: vec![Finding {
            severity: Severity::Error,
            code: "embedded_secret".into(),
            domain: None,
            path: Some("tools/x/tool.toml".into()),
            message: "a stored secret's value".into(),
        }],
    };
    let rec = f
        .changes
        .submit(f.proposal(SessionId::new(), "k = 1\n"), &bad, now())
        .await
        .unwrap();
    assert_eq!(rec.state, ChangeState::Rejected);
    assert_eq!(rec.result.as_ref().unwrap()["code"], "embedded_secret");
    assert_eq!(rec.decision, None, "T02 was asked about a rejected change");
    f.judge.then(Effect::Deny, false);
    let rec = f.submit(SessionId::new(), "k = 2\n").await;
    assert_eq!(rec.state, ChangeState::Rejected);
    assert_eq!(rec.result.as_ref().unwrap()["code"], "ring0_immutable");
    assert!(f.broker.all().is_empty(), "a person was asked");
}

/// T02 unavailable while judging: 503, and the change is `rejected`, not
/// left `validated` where it would hold a pending place with nothing to
/// move it on.
#[tokio::test]
async fn a_change_t02_cannot_judge_is_rejected_not_stranded() {
    let f = Fixture::new().await;
    f.judge
        .down
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let err = f
        .changes
        .submit(f.proposal(SessionId::new(), "a = 1\n"), &ok(), now())
        .await
        .unwrap_err();
    assert_eq!(err.wire(), (503, "storage_unavailable"));
    let all = f.changes.list(None);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].state, ChangeState::Rejected);
    assert_eq!(
        all[0].result.as_ref().unwrap()["code"],
        "policy_unavailable"
    );
    assert_eq!(f.changes.list(Some(ChangeState::Validated)), vec![]);
}

/// F04 §6 A12, adversarial: the approval binds the content, not the id.
/// Content swapped on disk after the approval (a stored record whose
/// operation and digest were both rewritten) and another change's
/// approved item are both refused, and T08-8 is never called.
#[tokio::test]
async fn an_approval_binds_the_content_not_the_change_id() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    let a = f.submit(SessionId::new(), "a = 1\n").await;
    f.judge.then(Effect::Ask, false);
    let b = f.submit(SessionId::new(), "b = 1\n").await;
    let item_a = a.decision.as_ref().unwrap().approval.unwrap();
    let item_b = b.decision.as_ref().unwrap().approval.unwrap();
    f.approve(item_a).await;
    f.approve(item_b).await;
    f.changes.sync(now()).await.unwrap();

    // a: its content swapped for other bytes, the digest resealed, after
    // the person approved the original.
    let path = f.dir(a.id).join("change.json");
    let mut stored: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let other = Digest::of(b"other content");
    stored["proposal"]["operations"][0]["sha256"] = json!(other);
    let mut swapped: Proposal = serde_json::from_value(stored["proposal"].clone()).unwrap();
    swapped.digest = swapped.content_digest();
    stored["proposal"] = serde_json::to_value(&swapped).unwrap();
    fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
    // b: pointed at a's approved item.
    let path = f.dir(b.id).join("change.json");
    let mut stored: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    stored["decision"]["approval"] = json!(item_a);
    fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();

    let changes = f.reopen();
    assert_eq!(
        changes.apply(a.id, swapped.digest.as_str(), now()).await,
        Err(ChangeError::DigestMismatch)
    );
    assert_eq!(
        changes.apply(a.id, &digest_of(&a), now()).await,
        Err(ChangeError::DigestMismatch)
    );
    assert!(matches!(
        changes.apply(b.id, &digest_of(&b), now()).await,
        Err(ChangeError::ApprovalRequired(_))
    ));
    assert!(f.apply.calls.lock().unwrap().is_empty());
    assert_eq!(changes.get(a.id).unwrap().state, ChangeState::Approved);
}

/// T08 §4.11: only the proposing session or an operator withdraws, and
/// only a pending change; its item is cancelled with it.
#[tokio::test]
async fn only_the_proposer_or_an_operator_withdraws() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    let session = SessionId::new();
    let rec = f.submit(session, "a = 1\n").await;
    let item = rec.decision.as_ref().unwrap().approval.unwrap();
    assert_eq!(
        f.changes
            .withdraw(rec.id, Withdrawer::Harness(SessionId::new()), now())
            .await,
        Err(ChangeError::Forbidden)
    );
    let gone = f
        .changes
        .withdraw(rec.id, Withdrawer::Harness(session), now())
        .await
        .unwrap();
    assert_eq!(gone.state, ChangeState::Withdrawn);
    let item = f.broker.get(item).unwrap();
    assert_eq!(
        (item.state, item.cancel_cause.as_deref()),
        (State::Cancelled, Some("change_withdrawn"))
    );
    assert_eq!(
        f.changes
            .withdraw(rec.id, Withdrawer::Operator, now())
            .await,
        Err(ChangeError::Finished("withdrawn"))
    );
    let rec = f.submit(SessionId::new(), "b = 1\n").await;
    assert_eq!(
        f.changes
            .withdraw(rec.id, Withdrawer::Operator, now())
            .await
            .unwrap()
            .state,
        ChangeState::Withdrawn
    );
}

/// T08 §4.6: an activation supersedes every pending change on the old
/// base, and cancels its item; T08-8's own `generation_conflict` does the
/// same for the change being applied.
#[tokio::test]
async fn an_activation_supersedes_changes_on_the_old_base() {
    let f = Fixture::new().await;
    let first = f.submit(SessionId::new(), "a = 1\n").await;
    f.judge.then(Effect::Ask, false);
    let waiting = f.submit(SessionId::new(), "b = 1\n").await;
    let approved = f.submit(SessionId::new(), "c = 1\n").await;
    f.changes
        .apply(first.id, &digest_of(&first), now())
        .await
        .unwrap();
    for id in [waiting.id, approved.id] {
        let rec = f.changes.get(id).unwrap();
        assert_eq!(rec.state, ChangeState::Superseded);
        assert_eq!(rec.result.as_ref().unwrap()["code"], "generation_conflict");
    }
    let item = f
        .broker
        .get(waiting.decision.unwrap().approval.unwrap())
        .unwrap();
    assert_eq!(item.cancel_cause.as_deref(), Some("change_superseded"));

    let rec = f.submit(SessionId::new(), "d = 1\n").await;
    f.apply
        .fail
        .lock()
        .unwrap()
        .push_back("generation_conflict");
    let err = f.changes.apply(rec.id, &digest_of(&rec), now()).await;
    assert_eq!(err.unwrap_err().wire(), (409, "generation_conflict"));
    assert_eq!(
        f.changes.get(rec.id).unwrap().state,
        ChangeState::Superseded
    );
    assert_eq!(f.changes.supersede(g(1), now()).await.unwrap(), vec![]);
}

/// T08-8's failures: one that changed nothing (`drift_pending`,
/// `internal`) leaves the change `approved` to retry; a package failure
/// rolls it back.
#[tokio::test]
async fn a_failed_apply_follows_what_t08_8_says() {
    let f = Fixture::new().await;
    let rec = f.submit(SessionId::new(), "a = 1\n").await;
    for (code, wire) in [
        ("drift_pending", (409, "drift_pending")),
        ("internal", (500, "internal_error")),
    ] {
        f.apply.fail.lock().unwrap().push_back(code);
        let err = f.changes.apply(rec.id, &digest_of(&rec), now()).await;
        assert_eq!(err.unwrap_err().wire(), wire);
        assert_eq!(f.changes.get(rec.id).unwrap().state, ChangeState::Approved);
    }
    f.apply.fail.lock().unwrap().push_back("package_failed");
    let err = f.changes.apply(rec.id, &digest_of(&rec), now()).await;
    assert_eq!(err.unwrap_err().wire(), (422, "package_failed"));
    let rec = f.changes.get(rec.id).unwrap();
    assert_eq!(rec.state, ChangeState::RolledBack);
    assert_eq!(rec.result.as_ref().unwrap()["code"], "package_failed");
}

/// T08 §4.12: past 64 pending changes a new one is refused (429), and
/// accepted again once one is no longer pending.
#[tokio::test]
async fn the_sixty_fifth_pending_change_is_refused() {
    let f = Fixture::new().await;
    let mut first = None;
    for i in 0..MAX_PENDING {
        let rec = f.submit(SessionId::new(), &format!("n = {i}\n")).await;
        first.get_or_insert(rec.id);
    }
    let err = f
        .changes
        .submit(f.proposal(SessionId::new(), "n = -1\n"), &ok(), now())
        .await
        .unwrap_err();
    assert_eq!(err.wire(), (429, "limit_exceeded"));
    f.changes
        .withdraw(first.unwrap(), Withdrawer::Operator, now())
        .await
        .unwrap();
    f.submit(SessionId::new(), "n = -1\n").await;
}

/// The records survive a restart; the staged content of pending and
/// recently finished changes is live for prune; finished records leave
/// after seven days, unless an apply journal is still beside them.
#[tokio::test]
async fn records_survive_a_restart_and_finished_ones_leave_after_a_week() {
    let f = Fixture::new().await;
    let done = f.submit(SessionId::new(), "b = 1\n").await;
    let done = f
        .changes
        .apply(done.id, &digest_of(&done), now())
        .await
        .unwrap();
    // After the activation, which supersedes anything pending before it
    // (the stand-in leaves the store's current as it was, so base 1 is
    // still accepted).
    let pending = f.submit(SessionId::new(), "a = 1\n").await;
    let journaled = f.submit(SessionId::new(), "c = 1\n").await;
    let journaled = f
        .changes
        .withdraw(journaled.id, Withdrawer::Operator, now())
        .await
        .unwrap();
    fs::write(f.dir(journaled.id).join("apply.journal"), b"{}").unwrap();

    let changes = f.reopen();
    assert_eq!(changes.get(pending.id).unwrap(), pending);
    assert_eq!(changes.get(done.id).unwrap(), done);
    assert_eq!(changes.list(None).len(), 3);
    assert_eq!(changes.list(Some(ChangeState::Applied)), vec![done.clone()]);
    let objects = |r: &andromeda_daemon::changes::ChangeRecord| puts(&r.proposal);
    let live = changes.live_objects(now());
    for r in [&pending, &done, &journaled] {
        assert!(objects(r).iter().all(|d| live.contains(d)));
    }

    let later = now() + TimeDelta::days(8);
    assert_eq!(changes.retain(later).await.unwrap(), vec![done.id]);
    assert!(!f.dir(done.id).exists());
    assert!(f.dir(journaled.id).join("change.json").exists());
    let live = changes.live_objects(later);
    assert!(objects(&pending).iter().all(|d| live.contains(d)));
    assert!(!objects(&done).iter().any(|d| live.contains(d)));
    assert_eq!(f.reopen().list(None).len(), 2);
}

/// §4.6 adversarial: no state reaches `applying` but `approved`, and
/// nothing leaves a final state.
#[test]
fn no_state_skips_approval_or_leaves_a_final_state() {
    use ChangeState as S;
    let all = [
        S::Proposed,
        S::Validated,
        S::AwaitingApproval,
        S::Approved,
        S::Applying,
        S::Verifying,
        S::Applied,
        S::RolledBack,
        S::Rejected,
        S::Withdrawn,
        S::Superseded,
    ];
    for from in all {
        for to in all {
            if to == S::Applying {
                assert_eq!(
                    from.may_become(to),
                    from == S::Approved,
                    "{from:?} → {to:?}"
                );
            }
            if to == S::Approved {
                assert!(
                    !from.may_become(to)
                        || matches!(from, S::Validated | S::AwaitingApproval | S::Applying),
                    "{from:?} → {to:?}"
                );
            }
            if from.terminal() {
                assert!(!from.may_become(to), "{from:?} → {to:?}");
            }
        }
    }
}
