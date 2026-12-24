#![cfg(unix)]
//! T08-7 part 1: the change state machine (T08 §4.6) with T02's judgement
//! and the broker's `change` items (F04 §5.1). Proposals come from T08-5's
//! real `propose` on a started home, previews from T08-12's `preview`;
//! T02, T08-8 and the audit log are stand-ins.

use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use andromeda_core::{ApprovalId, ChangeId, GenerationId, Principal, SessionId};
use andromeda_daemon::approvals::{
    ApprovalAudit, ApprovalBroker, ApprovalError, AuditEntry, BrokerConfig, Decide, DecidedBy,
    Decision, Scope, State,
};
use andromeda_daemon::changes::{
    Activated, Applier, ApplyFailure, ApprovedChange, Caller, ChangeError, ChangeJudge,
    ChangeRecord, ChangeService, ChangeState, Effect, Judgement, KERNEL_PLACES, MAX_PENDING,
    OPERATOR_PLACES, Reason, Recovered,
};
use andromeda_harness::change::{
    ChangeRequest, Finding, Operation, Preview, Proposal, Severity, Submitter, Validation, preview,
    propose,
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

/// The audit log: every record, or none while `fail` is set; with
/// `partial`, a kind's records fail after the first few.
#[derive(Default)]
struct Audit {
    records: Mutex<Vec<AuditEntry>>,
    fail: AtomicBool,
    partial: Mutex<Option<(&'static str, usize)>>,
}

impl Audit {
    fn fail(&self, on: bool) {
        self.fail.store(on, Ordering::SeqCst);
    }

    /// `kind`'s records fail after the next `n` (a write that fails part
    /// way through).
    fn fail_after(&self, kind: &'static str, n: usize) {
        *self.partial.lock().unwrap() = Some((kind, n));
    }

    /// The `change.*` records of `change`, as (kind, state, principal).
    fn of(&self, change: ChangeId) -> Vec<(&'static str, Value, Principal)> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.kind.starts_with("change.") && e.change == Some(change))
            .map(|e| (e.kind, e.data["state"].clone(), e.principal))
            .collect()
    }

    fn last(&self, kind: &str) -> AuditEntry {
        self.records
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|e| e.kind == kind)
            .cloned()
            .unwrap()
    }
}

impl ApprovalAudit for Audit {
    fn record(&self, e: AuditEntry) -> PortFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            if self.fail.load(Ordering::SeqCst) {
                return Err("the audit log is full".into());
            }
            if let Some((kind, left)) = self.partial.lock().unwrap().as_mut()
                && *kind == e.kind
            {
                if *left == 0 {
                    return Err("the audit log is full".into());
                }
                *left -= 1;
            }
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
    asked: Mutex<usize>,
    /// T02 or the session service unavailable.
    down: AtomicBool,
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
        _validation: &'a Validation,
    ) -> PortFuture<'a, Result<Judgement, String>> {
        Box::pin(async move {
            *self.asked.lock().unwrap() += 1;
            if self.down.load(Ordering::SeqCst) {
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

/// What T08-8 was handed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    change: ChangeId,
    digest: Digest,
    tainted: bool,
    approval: Option<ApprovalId>,
    by: Caller,
}

type Hook = Box<dyn FnOnce() + Send>;

/// T08-8 as configured: records each call; runs `during` once (what goes
/// wrong while it activates); the next outcomes in order, then the next
/// generation.
#[derive(Default)]
struct Apply {
    calls: Mutex<Vec<Seen>>,
    fail: Mutex<VecDeque<&'static str>>,
    during: Mutex<Option<Hook>>,
    /// No production applier (the kernel's slot before it is put in).
    unwired: AtomicBool,
}

impl Apply {
    fn during(&self, hook: impl FnOnce() + Send + 'static) {
        *self.during.lock().unwrap() = Some(Box::new(hook));
    }
}

impl Applier for Apply {
    fn wired(&self) -> bool {
        !self.unwired.load(Ordering::SeqCst)
    }

    fn apply<'a>(
        &'a self,
        change: &'a ApprovedChange,
        _now: DateTime<Utc>,
    ) -> PortFuture<'a, Result<Activated, ApplyFailure>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(Seen {
                change: change.change(),
                digest: change.digest().clone(),
                tainted: change.tainted(),
                approval: change.approval(),
                by: change.by(),
            });
            if let Some(hook) = self.during.lock().unwrap().take() {
                hook();
            }
            let previous = change.proposal().base_generation;
            if let Some(code) = self.fail.lock().unwrap().pop_front() {
                // T08-9's unrecovered verification names the generation
                // that stays current.
                let activated = (code == "verification_unrecovered").then(|| Activated {
                    generation: GenerationId::new(previous.get() + 1).unwrap(),
                    previous,
                });
                // The same code without the generation it made current.
                let code = if code == "verification_unrecovered, no generation" {
                    "verification_unrecovered"
                } else {
                    code
                };
                return Err(ApplyFailure {
                    code: code.into(),
                    message: format!("{code} (stand-in)"),
                    activated,
                });
            }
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

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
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
        let changes = Self::service(root, &broker, &audit, &judge, &apply);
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
        audit: &Arc<Audit>,
        judge: &Arc<Judge>,
        apply: &Arc<Apply>,
    ) -> ChangeService {
        ChangeService::open(
            root.join("kernel/changes"),
            broker.clone(),
            Arc::clone(audit) as Arc<dyn ApprovalAudit>,
            Arc::clone(judge) as Arc<dyn ChangeJudge>,
            Arc::clone(apply) as Arc<dyn Applier>,
        )
        .unwrap()
    }

    /// The service as a restart finds it.
    fn reopen(&self) -> ChangeService {
        Self::service(
            self.tmp.path(),
            &self.broker,
            &self.audit,
            &self.judge,
            &self.apply,
        )
    }

    fn dir(&self, id: ChangeId) -> PathBuf {
        self.tmp.path().join("kernel/changes").join(id.to_string())
    }

    /// The record as stored.
    fn on_disk(&self, id: ChangeId) -> ChangeRecord {
        serde_json::from_slice(&fs::read(self.dir(id).join("change.json")).unwrap()).unwrap()
    }

    /// T08-5's proposal of a tool file, from `session` (or an operator's).
    fn proposal_by(&self, session: Option<SessionId>, content: &str) -> Proposal {
        let by = if session.is_some() {
            Submitter::Harness
        } else {
            Submitter::Operator
        };
        self.proposal_of(by, session, content)
    }

    fn proposal_of(&self, by: Submitter, session: Option<SessionId>, content: &str) -> Proposal {
        let request: ChangeRequest = serde_json::from_value(json!({
            "base_generation": 1,
            "title": "add a tool",
            "rationale": "asked for",
            "session": session,
            "operations": [{"op": "put", "domain": "andromeda", "path": "tools/x/tool.toml",
                            "mode": "0644", "content_b64": b64(content.as_bytes())}],
        }))
        .unwrap();
        propose(&self.store, &self.layout, &request, by).unwrap()
    }

    fn proposal(&self, session: SessionId, content: &str) -> Proposal {
        self.proposal_by(Some(session), content)
    }

    /// T08-12's preview of `p`.
    fn preview(&self, p: &Proposal) -> Preview {
        preview(&self.store, &self.layout, p).unwrap()
    }

    async fn submit_with(
        &self,
        p: Proposal,
        validation: &Validation,
    ) -> Result<ChangeRecord, ChangeError> {
        let pv = self.preview(&p);
        self.changes.submit(p, validation, &pv, now()).await
    }

    async fn submit(&self, session: SessionId, content: &str) -> ChangeRecord {
        self.submit_with(self.proposal(session, content), &ok())
            .await
            .unwrap()
    }

    async fn approve(&self, approval: ApprovalId) {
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

/// V11's warning: apt deferred to the next start.
fn next_start() -> Validation {
    Validation {
        ok: true,
        findings: vec![Finding {
            severity: Severity::Warning,
            code: "package_next_start".into(),
            domain: None,
            path: Some("packages.toml".into()),
            message: "applies at the next start: apt jq; the channel is off".into(),
        }],
    }
}

fn decide_as(decision: Decision, digest: &str, principal: Principal) -> Decide {
    Decide {
        decision,
        digest: digest.into(),
        scope: (decision == Decision::Approve).then_some(Scope::Once),
        note: None,
        by: DecidedBy {
            principal,
            surface: "console".into(),
            uid: Some(1001),
            listener: Some("control".into()),
        },
        stopped: false,
    }
}

fn decide(decision: Decision, digest: &str) -> Decide {
    decide_as(decision, digest, Principal::Operator)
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

fn digest_of(rec: &ChangeRecord) -> String {
    rec.proposal.digest.as_str().to_owned()
}

fn approval_of(rec: &ChangeRecord) -> ApprovalId {
    rec.decision.as_ref().unwrap().approval.unwrap()
}

/// Every string equal to one of `names`' values, replaced by its name.
fn normalized(v: Value, names: &[(&str, String)]) -> Value {
    match v {
        Value::String(s) => names
            .iter()
            .find(|(_, value)| *value == s)
            .map_or(Value::String(s), |(name, _)| json!(name)),
        Value::Array(a) => Value::Array(a.into_iter().map(|x| normalized(x, names)).collect()),
        Value::Object(o) => Value::Object(
            o.into_iter()
                .map(|(k, x)| (k, normalized(x, names)))
                .collect(),
        ),
        other => other,
    }
}

fn golden(name: &str, value: &Value) {
    let path = format!("{}/tests/golden/{name}", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("ANDROMEDA_UPDATE_GOLDEN").is_some() {
        fs::create_dir_all(Path::new(&path).parent().unwrap()).unwrap();
        fs::write(&path, serde_json::to_string_pretty(value).unwrap() + "\n").unwrap();
    }
    let want: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(value, &want, "{name}");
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
        f.changes
            .apply(rec.id, &wrong, Caller::Operator, now())
            .await,
        Err(ChangeError::DigestMismatch)
    );
    assert_eq!(f.changes.get(rec.id).unwrap().state, ChangeState::Approved);
    let done = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Operator, now())
        .await
        .unwrap();
    assert_eq!(done.state, ChangeState::Applied);
    assert_eq!(done.result.as_ref().unwrap()["generation"], 2);
    assert!(done.finished_at.is_some());
    let calls = f.apply.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![Seen {
            change: rec.id,
            digest: rec.proposal.digest.clone(),
            tainted: false,
            approval: None,
            by: Caller::Operator,
        }]
    );
    assert_eq!(
        f.changes
            .apply(rec.id, &digest_of(&rec), Caller::Operator, now())
            .await,
        Err(ChangeError::Finished("applied"))
    );
    assert_eq!(f.apply.calls.lock().unwrap().len(), 1);
}

/// F04 §5.1: a change T02 asks about waits for its own `change` item,
/// which binds the change's digest and shows the person T08-12's preview;
/// it cannot be applied before a person approves, and the item is
/// consumed by the apply, at the apply's time.
#[tokio::test]
async fn a_change_that_asks_waits_for_its_own_item() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, true);
    let session = SessionId::new();
    let rec = f
        .submit_with(f.proposal(session, "schema = 1\n"), &next_start())
        .await
        .unwrap();
    assert_eq!(rec.state, ChangeState::AwaitingApproval);
    assert!(rec.tainted);
    let approval = approval_of(&rec);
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
    // #269 minor 3: the preview's files and effects (§4.11), as T08-12
    // makes them; V11's warning among the findings.
    let pv = serde_json::to_value(f.preview(&rec.proposal)).unwrap();
    assert_eq!(d["files"], pv["files"]);
    assert!(
        d["files"][0]["diff"]
            .as_str()
            .unwrap()
            .contains("+schema = 1"),
        "{d}"
    );
    assert_eq!(d["effects"], pv["effects"]);
    assert!(d["effects"]["packages"]["install"].is_array());
    assert_eq!(d["warnings"][0]["code"], "package_next_start");
    assert_eq!(d["why"][0]["code"], "executable_content");
    assert_eq!(d["taint_sources"][0]["kind"], "web");
    assert_eq!(d["ask_stats"]["asked"], 1);
    let requested = f.audit.last("approval.requested");
    assert_eq!(
        (
            requested.principal,
            requested.change,
            &requested.data["kind"]
        ),
        (Principal::Harness, Some(rec.id), &json!("change"))
    );
    // Asking again for the same change and content: the same item.
    assert_eq!(f.changes.sync(now()).await.unwrap(), Vec::<ChangeId>::new());

    assert_eq!(
        f.changes
            .apply(rec.id, &digest_of(&rec), Caller::Harness(session), now())
            .await,
        Err(ChangeError::ApprovalRequired("awaiting_approval"))
    );
    assert!(f.apply.calls.lock().unwrap().is_empty());
    f.approve(approval).await;
    assert_eq!(f.changes.sync(now()).await.unwrap(), vec![rec.id]);
    assert_eq!(f.changes.get(rec.id).unwrap().state, ChangeState::Approved);
    let done = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Harness(session), now())
        .await
        .unwrap();
    assert_eq!(done.state, ChangeState::Applied);
    assert!(
        f.apply.calls.lock().unwrap()[0].tainted,
        "the taint is passed on"
    );
    // NOTE: consumed at the apply's `now`, not the clock's.
    assert_eq!(f.broker.get(approval).unwrap().consumed_at, Some(now()));
}

/// #269 blocker 1, the failure it named: a person approves item X, LISA
/// applies, generation 2 is active. The log links all three: the item's
/// records name the change, `change.applied` names X, the generation and
/// who applied, and it is written before X is marked used. T08-8 is handed
/// X with the change (#269 blocker 2), for `generation.activated`.
#[tokio::test]
async fn the_log_links_the_approval_the_change_and_the_generation() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    let session = SessionId::new();
    let rec = f.submit(session, "a = 1\n").await;
    let x = approval_of(&rec);
    f.approve(x).await;
    f.changes.sync(now()).await.unwrap();
    f.changes
        .apply(rec.id, &digest_of(&rec), Caller::Harness(session), now())
        .await
        .unwrap();
    assert_eq!(f.broker.get(x).unwrap().consumed_at, Some(now()));

    let proposed = f.audit.last("change.proposed");
    assert_eq!(
        (proposed.principal, proposed.session, proposed.change),
        (Principal::Harness, Some(session), Some(rec.id))
    );
    assert_eq!(proposed.data["digest"], json!(rec.proposal.digest));
    assert_eq!(proposed.data["operations"], 1);
    for kind in ["approval.requested", "approval.decided"] {
        let e = f.audit.last(kind);
        assert_eq!(
            (e.change, &e.data["approval"]),
            (Some(rec.id), &json!(x)),
            "{kind}"
        );
    }
    let applied = f.audit.last("change.applied");
    assert_eq!(
        (
            applied.principal,
            applied.session,
            applied.change,
            applied.generation
        ),
        (Principal::Harness, Some(session), Some(rec.id), Some(g(2)))
    );
    assert_eq!(applied.data["approval"], json!(x));
    assert_eq!(applied.data["digest"], json!(rec.proposal.digest));
    assert_eq!(applied.data["result"]["previous"], 1);
    assert_eq!(
        f.audit.of(rec.id),
        vec![
            ("change.proposed", Value::Null, Principal::Harness),
            ("change.applied", json!("applied"), Principal::Harness),
        ]
    );
    let seen = f.apply.calls.lock().unwrap()[0].clone();
    assert_eq!(
        (seen.change, seen.approval, seen.by),
        (rec.id, Some(x), Caller::Harness(session))
    );
}

/// #269 blocker 1: every final state has its record (00 §7 has four
/// change kinds; `superseded` and `rolled_back` are `change.rejected` with
/// their state), and a withdrawal names who withdrew.
#[tokio::test]
async fn every_final_state_is_on_record() {
    let f = Fixture::new().await;
    let bad = Validation {
        ok: false,
        findings: vec![Finding {
            severity: Severity::Error,
            code: "embedded_secret".into(),
            domain: None,
            path: None,
            message: "a stored secret's value".into(),
        }],
    };
    let invalid = f
        .submit_with(f.proposal(SessionId::new(), "a = 1\n"), &bad)
        .await
        .unwrap();
    f.judge.then(Effect::Deny, false);
    let denied = f.submit(SessionId::new(), "b = 1\n").await;
    f.judge.then(Effect::Ask, false);
    let refused = f.submit(SessionId::new(), "c = 1\n").await;
    let digest = f.broker.get(approval_of(&refused)).unwrap().digest;
    f.broker
        .decide(
            approval_of(&refused),
            decide(Decision::Deny, &digest),
            now(),
        )
        .await
        .unwrap();
    f.changes.sync(now()).await.unwrap();
    let mine = SessionId::new();
    let by_harness = f.submit(mine, "d = 1\n").await;
    f.changes
        .withdraw(by_harness.id, Caller::Harness(mine), now())
        .await
        .unwrap();
    let by_operator = f.submit(SessionId::new(), "e = 1\n").await;
    f.changes
        .withdraw(by_operator.id, Caller::Operator, now())
        .await
        .unwrap();
    let rolled = f.submit(SessionId::new(), "f = 1\n").await;
    f.apply.fail.lock().unwrap().push_back("package_failed");
    f.changes
        .apply(rolled.id, &digest_of(&rolled), Caller::Operator, now())
        .await
        .unwrap_err();
    let stale = f.submit(SessionId::new(), "g = 1\n").await;
    let first = f.submit(SessionId::new(), "h = 1\n").await;
    f.changes
        .apply(first.id, &digest_of(&first), Caller::Operator, now())
        .await
        .unwrap();

    let ended = |state: &str, who: Principal| {
        vec![
            ("change.proposed", Value::Null, Principal::Harness),
            (
                if state == "withdrawn" {
                    "change.withdrawn"
                } else {
                    "change.rejected"
                },
                json!(state),
                who,
            ),
        ]
    };
    for (rec, state, who) in [
        (&invalid, "rejected", Principal::Kernel),
        (&denied, "rejected", Principal::Kernel),
        (&refused, "rejected", Principal::Kernel),
        (&by_harness, "withdrawn", Principal::Harness),
        (&by_operator, "withdrawn", Principal::Operator),
        (&rolled, "rolled_back", Principal::Kernel),
        (&stale, "superseded", Principal::Kernel),
    ] {
        assert_eq!(f.audit.of(rec.id), ended(state, who), "{state}");
    }
    let rejected = |id: ChangeId| {
        f.audit
            .records
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.kind == "change.rejected" && e.change == Some(id))
            .unwrap()
            .data["result"]["code"]
            .clone()
    };
    assert_eq!(rejected(invalid.id), "embedded_secret");
    assert_eq!(rejected(denied.id), "ring0_immutable");
    assert_eq!(rejected(refused.id), "approval_not_granted");
    assert_eq!(rejected(rolled.id), "package_failed");
    assert_eq!(rejected(stale.id), "generation_conflict");
}

/// #269 blocker 1, adversarial: no change moves unaudited. With the log
/// down nothing is submitted (no record, nobody asked), and a pending
/// change is neither withdrawn nor rejected; it moves once the log is back.
#[tokio::test]
async fn no_change_moves_without_its_record() {
    let f = Fixture::new().await;
    f.audit.fail(true);
    let err = f
        .submit_with(f.proposal(SessionId::new(), "a = 1\n"), &ok())
        .await
        .unwrap_err();
    assert_eq!(err.wire(), (503, "storage_unavailable"));
    assert_eq!(f.changes.list(None), vec![]);
    assert_eq!(*f.judge.asked.lock().unwrap(), 0, "T02 was asked");
    assert!(
        fs::read_dir(f.tmp.path().join("kernel/changes"))
            .unwrap()
            .next()
            .is_none()
    );

    f.audit.fail(false);
    let allowed = f.submit(SessionId::new(), "b = 1\n").await;
    f.judge.then(Effect::Ask, false);
    let asked = f.submit(SessionId::new(), "c = 1\n").await;
    let digest = f.broker.get(approval_of(&asked)).unwrap().digest;
    f.broker
        .decide(approval_of(&asked), decide(Decision::Deny, &digest), now())
        .await
        .unwrap();
    f.audit.fail(true);
    assert!(matches!(
        f.changes
            .withdraw(allowed.id, Caller::Operator, now())
            .await,
        Err(ChangeError::Unavailable(_))
    ));
    assert!(f.changes.sync(now()).await.is_err());
    for (rec, state) in [
        (&allowed, ChangeState::Approved),
        (&asked, ChangeState::AwaitingApproval),
    ] {
        assert_eq!(f.changes.get(rec.id).unwrap().state, state);
        assert_eq!(f.on_disk(rec.id).state, state);
    }

    f.audit.fail(false);
    assert_eq!(f.changes.sync(now()).await.unwrap(), vec![asked.id]);
    f.changes
        .withdraw(allowed.id, Caller::Operator, now())
        .await
        .unwrap();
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
        ids.push((rec.id, approval_of(&rec), session));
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
            f.changes
                .apply(*id, &digest_of(&rec), Caller::Operator, now())
                .await,
            Err(ChangeError::Finished("rejected"))
        );
    }
    assert!(f.apply.calls.lock().unwrap().is_empty());
}

/// #269 minor 1: a closed session cancels approved items not yet used
/// (F04 §5.2). A change already `approved` by such an item is rejected,
/// by the next sync or by the apply itself (409, not a misleading 422),
/// and no longer holds a pending place.
#[tokio::test]
async fn a_closed_session_rejects_its_approved_changes() {
    let f = Fixture::new().await;
    let session = SessionId::new();
    let mut recs = Vec::new();
    for content in ["a = 1\n", "b = 1\n"] {
        f.judge.then(Effect::Ask, false);
        let rec = f.submit(session, content).await;
        f.approve(approval_of(&rec)).await;
        recs.push(rec);
    }
    f.changes.sync(now()).await.unwrap();
    assert_eq!(f.changes.list(Some(ChangeState::Approved)).len(), 2);
    f.broker.cancel_session(session, now()).await.unwrap();

    assert_eq!(
        f.changes
            .apply(recs[0].id, &digest_of(&recs[0]), Caller::Operator, now())
            .await,
        Err(ChangeError::Finished("rejected"))
    );
    assert_eq!(f.changes.sync(now()).await.unwrap(), vec![recs[1].id]);
    for rec in &recs {
        let rec = f.changes.get(rec.id).unwrap();
        assert_eq!(rec.state, ChangeState::Rejected);
        assert_eq!(rec.result.as_ref().unwrap()["state"], "cancelled");
        assert_eq!(f.on_disk(rec.id), rec);
    }
    assert!(f.apply.calls.lock().unwrap().is_empty());
    assert!(f.changes.list(None).iter().all(|r| !r.state.pending()));

    // An approval is used once: an item already consumed applies nothing.
    f.judge.then(Effect::Ask, false);
    let used = f.submit(SessionId::new(), "c = 1\n").await;
    f.approve(approval_of(&used)).await;
    f.changes.sync(now()).await.unwrap();
    f.broker
        .consume_at(approval_of(&used), now())
        .await
        .unwrap();
    assert_eq!(
        f.changes
            .apply(used.id, &digest_of(&used), Caller::Operator, now())
            .await,
        Err(ChangeError::Finished("rejected"))
    );
    let used = f.changes.get(used.id).unwrap();
    assert_eq!(used.result.as_ref().unwrap()["state"], "consumed");
    assert!(f.apply.calls.lock().unwrap().is_empty());
}

/// #269 minor 1: `submit` stores `proposed` and `validated` (and may have
/// made an item) before it stores its outcome. What a crash leaves there
/// is rejected at the next sync (`submit_interrupted`), its item cancelled,
/// so it does not hold a pending place for good.
#[tokio::test]
async fn an_interrupted_submit_is_rejected_at_the_next_sync() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    let asked = f.submit(SessionId::new(), "a = 1\n").await;
    let item = approval_of(&asked);
    let allowed = f.submit(SessionId::new(), "b = 1\n").await;
    // As a crash leaves them: `validated` with its item made, `proposed`.
    for (rec, state) in [(&asked, "validated"), (&allowed, "proposed")] {
        let path = f.dir(rec.id).join("change.json");
        let mut stored: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        stored["state"] = json!(state);
        stored.as_object_mut().unwrap().remove("decision");
        fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
    }

    let changes = f.reopen();
    let mut moved = changes.sync(now()).await.unwrap();
    moved.sort();
    let mut want = vec![asked.id, allowed.id];
    want.sort();
    assert_eq!(moved, want);
    for rec in [&asked, &allowed] {
        let rec = changes.get(rec.id).unwrap();
        assert_eq!(rec.state, ChangeState::Rejected);
        assert_eq!(rec.result.as_ref().unwrap()["code"], "submit_interrupted");
    }
    let item = f.broker.get(item).unwrap();
    assert_eq!(
        (item.state, item.cancel_cause.as_deref()),
        (State::Cancelled, Some("change_rejected"))
    );
    assert_eq!(changes.sync(now()).await.unwrap(), vec![]);
}

/// T08 §4.6, §4.7: an error finding or T02's deny rejects the change at
/// once, and asks nobody. So does a validation that is not `ok` without
/// naming an error (#269 NOTE).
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
        .submit_with(f.proposal(SessionId::new(), "k = 1\n"), &bad)
        .await
        .unwrap();
    assert_eq!(rec.state, ChangeState::Rejected);
    assert_eq!(rec.result.as_ref().unwrap()["code"], "embedded_secret");
    assert_eq!(rec.decision, None, "T02 was asked about a rejected change");
    let not_ok = Validation {
        ok: false,
        findings: vec![],
    };
    let rec = f
        .submit_with(f.proposal(SessionId::new(), "k = 3\n"), &not_ok)
        .await
        .unwrap();
    assert_eq!(rec.state, ChangeState::Rejected);
    assert_eq!(rec.result.as_ref().unwrap()["code"], "validation_failed");
    assert_eq!(*f.judge.asked.lock().unwrap(), 0, "T02 was asked");
    f.judge.then(Effect::Deny, false);
    let rec = f.submit(SessionId::new(), "k = 2\n").await;
    assert_eq!(rec.state, ChangeState::Rejected);
    assert_eq!(rec.result.as_ref().unwrap()["code"], "ring0_immutable");
    assert!(f.broker.all().is_empty(), "a person was asked");
}

/// #269 NOTE, adversarial: a proposal whose digest is not its content's
/// (not sealed after a change), or a preview of other content, is refused
/// before anything is recorded or anyone asked: a person never approves a
/// digest that is not what they were shown.
#[tokio::test]
async fn an_unsealed_proposal_or_another_preview_is_refused() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    f.judge.then(Effect::Ask, false);
    let mut unsealed = f.proposal(SessionId::new(), "a = 1\n");
    let pv = f.preview(&unsealed);
    if let Operation::Put { sha256, .. } = &mut unsealed.operations[0] {
        *sha256 = Digest::of(b"other content");
    }
    let err = f
        .changes
        .submit(unsealed, &ok(), &pv, now())
        .await
        .unwrap_err();
    assert_eq!(err.wire(), (500, "internal_error"));
    let p = f.proposal(SessionId::new(), "b = 1\n");
    let other = f.preview(&f.proposal(SessionId::new(), "c = 1\n"));
    let err = f.changes.submit(p, &ok(), &other, now()).await.unwrap_err();
    assert_eq!(err.wire(), (500, "internal_error"));
    assert_eq!(f.changes.list(None), vec![]);
    assert_eq!(*f.judge.asked.lock().unwrap(), 0, "T02 was asked");
    assert!(f.broker.all().is_empty(), "a person was asked");
    assert!(f.audit.records.lock().unwrap().is_empty());
}

/// T02 unavailable while judging: 503, and the change is `rejected`, not
/// left `validated` where it would hold a pending place with nothing to
/// move it on.
#[tokio::test]
async fn a_change_t02_cannot_judge_is_rejected_not_stranded() {
    let f = Fixture::new().await;
    f.judge.down.store(true, Ordering::SeqCst);
    let err = f
        .submit_with(f.proposal(SessionId::new(), "a = 1\n"), &ok())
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
/// approved item are both refused (the latter rejected as `foreign`), and
/// T08-8 is never called.
#[tokio::test]
async fn an_approval_binds_the_content_not_the_change_id() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    let a = f.submit(SessionId::new(), "a = 1\n").await;
    f.judge.then(Effect::Ask, false);
    let b = f.submit(SessionId::new(), "b = 1\n").await;
    let item_a = approval_of(&a);
    let item_b = approval_of(&b);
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
        changes
            .apply(a.id, swapped.digest.as_str(), Caller::Operator, now())
            .await,
        Err(ChangeError::DigestMismatch)
    );
    assert_eq!(
        changes
            .apply(a.id, &digest_of(&a), Caller::Operator, now())
            .await,
        Err(ChangeError::DigestMismatch)
    );
    // b follows its item before its state is looked at (#409 review): an
    // item not its own rejects it there, as sync would.
    assert_eq!(
        changes
            .apply(b.id, &digest_of(&b), Caller::Operator, now())
            .await,
        Err(ChangeError::Finished("rejected"))
    );
    assert!(f.apply.calls.lock().unwrap().is_empty());
    assert_eq!(changes.get(a.id).unwrap().state, ChangeState::Approved);
    assert_eq!(changes.sync(now()).await.unwrap(), Vec::<ChangeId>::new());
    let b = changes.get(b.id).unwrap();
    assert_eq!(b.state, ChangeState::Rejected);
    assert_eq!(b.result.as_ref().unwrap()["state"], "foreign");
}

/// F04 §6.2, adversarial, for a change's item: LISA cannot approve its own
/// change. Nobody but an operator or the host decides (a harness, tool,
/// kernel or viewer caller gets 403), and the change stays where it was.
#[tokio::test]
async fn lisa_cannot_approve_its_own_change() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, true);
    let session = SessionId::new();
    let rec = f.submit(session, "a = 1\n").await;
    let item = approval_of(&rec);
    for principal in [
        Principal::Harness,
        Principal::Tool,
        Principal::Kernel,
        Principal::Viewer,
    ] {
        assert_eq!(
            f.broker
                .decide(
                    item,
                    decide_as(Decision::Approve, &digest_of(&rec), principal),
                    now()
                )
                .await,
            Err(ApprovalError::Forbidden),
            "{principal:?}"
        );
    }
    assert_eq!(f.broker.get(item).unwrap().state, State::Pending);
    assert_eq!(f.changes.sync(now()).await.unwrap(), vec![]);
    assert_eq!(
        f.changes
            .apply(rec.id, &digest_of(&rec), Caller::Harness(session), now())
            .await,
        Err(ChangeError::ApprovalRequired("awaiting_approval"))
    );
    assert!(f.apply.calls.lock().unwrap().is_empty());
}

/// #269 NOTE: an operator's change that asks (principal separation
/// degraded) is requested and proposed as the operator, not the kernel.
#[tokio::test]
async fn an_operators_change_is_on_record_as_the_operator() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    let rec = f
        .submit_with(f.proposal_by(None, "a = 1\n"), &ok())
        .await
        .unwrap();
    assert_eq!(rec.state, ChangeState::AwaitingApproval);
    let requested = f.audit.last("approval.requested");
    assert_eq!(
        (requested.principal, requested.session),
        (Principal::Operator, None)
    );
    assert_eq!(
        f.audit.last("change.proposed").principal,
        Principal::Operator
    );
}

/// T08 §4.11: only the proposing session or an operator withdraws, and
/// only a pending change; its item is cancelled with it.
#[tokio::test]
async fn only_the_proposer_or_an_operator_withdraws() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    let session = SessionId::new();
    let rec = f.submit(session, "a = 1\n").await;
    let item = approval_of(&rec);
    assert_eq!(
        f.changes
            .withdraw(rec.id, Caller::Harness(SessionId::new()), now())
            .await,
        Err(ChangeError::Forbidden)
    );
    let gone = f
        .changes
        .withdraw(rec.id, Caller::Harness(session), now())
        .await
        .unwrap();
    assert_eq!(gone.state, ChangeState::Withdrawn);
    let item = f.broker.get(item).unwrap();
    assert_eq!(
        (item.state, item.cancel_cause.as_deref()),
        (State::Cancelled, Some("change_withdrawn"))
    );
    assert_eq!(
        f.changes.withdraw(rec.id, Caller::Operator, now()).await,
        Err(ChangeError::Finished("withdrawn"))
    );
    let rec = f.submit(SessionId::new(), "b = 1\n").await;
    assert_eq!(
        f.changes
            .withdraw(rec.id, Caller::Operator, now())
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
        .apply(first.id, &digest_of(&first), Caller::Operator, now())
        .await
        .unwrap();
    for id in [waiting.id, approved.id] {
        let rec = f.changes.get(id).unwrap();
        assert_eq!(rec.state, ChangeState::Superseded);
        assert_eq!(rec.result.as_ref().unwrap()["code"], "generation_conflict");
    }
    let item = f.broker.get(approval_of(&waiting)).unwrap();
    assert_eq!(item.cancel_cause.as_deref(), Some("change_superseded"));

    let rec = f.submit(SessionId::new(), "d = 1\n").await;
    f.apply
        .fail
        .lock()
        .unwrap()
        .push_back("generation_conflict");
    let err = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Operator, now())
        .await;
    assert_eq!(err.unwrap_err().wire(), (409, "generation_conflict"));
    assert_eq!(
        f.changes.get(rec.id).unwrap().state,
        ChangeState::Superseded
    );
    assert_eq!(f.changes.supersede(g(1), now()).await.unwrap(), vec![]);
}

/// #269 minor 2: once T08-8 activated the generation, the apply succeeds,
/// whatever fails after it. Here the log goes down and the record's
/// directory stops taking files during the activation: `change.applied`,
/// the record's file and the older change's cancellation all fail, and
/// the caller still learns the change is applied (an error would say it
/// was not). The older change is superseded by a later run.
#[tokio::test]
async fn an_activated_change_is_applied_whatever_fails_after() {
    let f = Fixture::new().await;
    let rec = f.submit(SessionId::new(), "a = 1\n").await;
    f.judge.then(Effect::Ask, false);
    let waiting = f.submit(SessionId::new(), "b = 1\n").await;
    let dir = f.dir(rec.id);
    let audit = Arc::clone(&f.audit);
    let locked = dir.clone();
    f.apply.during(move || {
        audit.fail(true);
        set_mode(&locked, 0o500);
    });
    let done = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Operator, now())
        .await;
    set_mode(&dir, 0o700);
    f.audit.fail(false);
    let done = done.unwrap();
    assert_eq!(done.state, ChangeState::Applied);
    assert_eq!(f.changes.get(rec.id).unwrap(), done);
    assert_eq!(
        f.changes.get(waiting.id).unwrap().state,
        ChangeState::AwaitingApproval
    );
    assert_eq!(
        f.changes.supersede(g(2), now()).await.unwrap(),
        vec![waiting.id]
    );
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
        let err = f
            .changes
            .apply(rec.id, &digest_of(&rec), Caller::Operator, now())
            .await;
        assert_eq!(err.unwrap_err().wire(), wire);
        assert_eq!(f.changes.get(rec.id).unwrap().state, ChangeState::Approved);
    }
    f.apply.fail.lock().unwrap().push_back("package_failed");
    let err = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Operator, now())
        .await;
    assert_eq!(err.unwrap_err().wire(), (422, "package_failed"));
    let rec = f.changes.get(rec.id).unwrap();
    assert_eq!(rec.state, ChangeState::RolledBack);
    assert_eq!(rec.result.as_ref().unwrap()["code"], "package_failed");
}

/// #269 re-review minor 1: a rollback used the approval (the packages ran
/// and were undone), so its item is marked consumed once `change.rejected`
/// (`rolled_back`) names it, and is not left approved and unused until the
/// session closes. A failure that changed nothing leaves it unused for the
/// retry.
#[tokio::test]
async fn a_rolled_back_change_uses_its_approval() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    let session = SessionId::new();
    let rec = f.submit(session, "a = 1\n").await;
    let x = approval_of(&rec);
    f.approve(x).await;
    f.changes.sync(now()).await.unwrap();
    f.apply.fail.lock().unwrap().push_back("drift_pending");
    f.changes
        .apply(rec.id, &digest_of(&rec), Caller::Harness(session), now())
        .await
        .unwrap_err();
    assert_eq!(f.broker.get(x).unwrap().consumed_at, None, "for the retry");

    let later = now() + TimeDelta::seconds(5);
    f.apply.fail.lock().unwrap().push_back("package_failed");
    let err = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Harness(session), later)
        .await;
    assert_eq!(err.unwrap_err().wire(), (422, "package_failed"));
    assert_eq!(
        f.changes.get(rec.id).unwrap().state,
        ChangeState::RolledBack
    );
    let item = f.broker.get(x).unwrap();
    assert_eq!(
        (item.state, item.consumed_at),
        (State::Approved, Some(later))
    );
    let rolled = f.audit.last("change.rejected");
    assert_eq!(
        (
            rolled.change,
            &rolled.data["state"],
            &rolled.data["approval"]
        ),
        (Some(rec.id), &json!("rolled_back"), &json!(x))
    );
    // Used, so a closed session finds nothing of it to cancel.
    assert_eq!(
        f.broker.cancel_session(session, later).await.unwrap(),
        vec![]
    );
    assert_eq!(f.broker.get(x).unwrap().state, State::Approved);
}

/// T08 §4.12: 64 changes may wait, the last places not for everyone: the
/// harness is refused (429) with 48 waiting, the kernel with 56, so
/// neither keeps an operator from proposing. A place is free again once a
/// change no longer waits. `admit` (before the content is staged) and
/// `submit` agree.
#[tokio::test]
async fn the_queue_keeps_places_for_the_kernel_and_an_operator() {
    let f = Fixture::new().await;
    let session = SessionId::new();
    let harness = MAX_PENDING - OPERATOR_PLACES - KERNEL_PLACES;
    assert_eq!((harness, KERNEL_PLACES, OPERATOR_PLACES), (48, 8, 8));
    let mut n = 0;
    let mut first = None;
    for (by, session, places) in [
        (Submitter::Harness, Some(session), harness),
        (Submitter::System, None, KERNEL_PLACES),
        (Submitter::Operator, None, OPERATOR_PLACES),
    ] {
        let mut next = || {
            n += 1;
            f.proposal_of(by, session, &format!("n = {n}\n"))
        };
        for _ in 0..places {
            f.changes.admit(by, now()).unwrap();
            let rec = f.submit_with(next(), &ok()).await.unwrap();
            first.get_or_insert(rec.id);
        }
        let refused = f.submit_with(next(), &ok()).await.unwrap_err();
        assert_eq!(refused.wire(), (429, "limit_exceeded"), "{by:?}");
        assert_eq!(f.changes.admit(by, now()), Err(refused), "{by:?}");
    }
    f.changes
        .withdraw(first.unwrap(), Caller::Operator, now())
        .await
        .unwrap();
    f.changes.admit(Submitter::Operator, now()).unwrap();
    f.changes.admit(Submitter::System, now()).unwrap_err();
}

/// A change T02 allowed has no item to expire, so it kept its place in the
/// queue for good when nobody applied it. It ends (`rejected`) with the
/// session that proposed it, at the next follow for a session that closed
/// while nobody told the service (a restart), or once it waited as long as
/// a person would be waited for (24 hours).
#[tokio::test]
async fn an_allowed_change_does_not_wait_for_good() {
    let f = Fixture::new().await;
    let (closed, open) = (SessionId::new(), SessionId::new());
    let orphan = f.submit(closed, "a = 1\n").await;
    let kept = f.submit(open, "b = 1\n").await;
    let operators = f
        .submit_with(f.proposal_by(None, "c = 1\n"), &ok())
        .await
        .unwrap();
    assert_eq!(f.changes.sync(now()).await.unwrap(), vec![], "all waiting");

    let changes = f.reopen().with_sessions(move |s| s != closed);
    assert_eq!(changes.sync(now()).await.unwrap(), vec![orphan.id]);
    let rec = changes.get(orphan.id).unwrap();
    assert_eq!(rec.state, ChangeState::Rejected);
    assert_eq!(rec.result.as_ref().unwrap()["code"], "session_closed");
    assert_eq!(f.on_disk(orphan.id), rec);
    let ended = f.audit.last("change.rejected");
    assert_eq!(
        (ended.change, ended.principal),
        (Some(orphan.id), Principal::Kernel)
    );
    assert_eq!(
        changes
            .apply(orphan.id, &digest_of(&orphan), Caller::Operator, now())
            .await,
        Err(ChangeError::Finished("rejected"))
    );

    let almost = now() + TimeDelta::hours(24) - TimeDelta::seconds(1);
    assert_eq!(changes.sync(almost).await.unwrap(), vec![]);
    let mut late = changes.sync(now() + TimeDelta::hours(24)).await.unwrap();
    late.sort();
    let mut want = vec![kept.id, operators.id];
    want.sort();
    assert_eq!(late, want);
    for id in want {
        let rec = changes.get(id).unwrap();
        assert_eq!(rec.state, ChangeState::Rejected);
        assert_eq!(rec.result.as_ref().unwrap()["code"], "change_expired");
    }
    assert!(f.apply.calls.lock().unwrap().is_empty());
}

/// The broker tells the service of a closed session even when it had no
/// item to cancel: the session's allowed changes have ended when the close
/// is answered, and nobody else's.
#[tokio::test]
async fn a_closed_session_ends_its_allowed_changes_at_once() {
    use andromeda_daemon::approvals::ChangeFollower;
    let f = Fixture::new().await;
    let follower: Arc<dyn ChangeFollower> = Arc::new(f.changes.clone());
    f.broker.follow_changes(Arc::downgrade(&follower));
    let session = SessionId::new();
    let mine = f.submit(session, "a = 1\n").await;
    let other = f.submit(SessionId::new(), "b = 1\n").await;
    assert_eq!(
        f.broker.cancel_session(session, now()).await.unwrap(),
        vec![],
        "no item to cancel"
    );
    let rec = f.changes.get(mine.id).unwrap();
    assert_eq!(rec.state, ChangeState::Rejected);
    assert_eq!(rec.result.as_ref().unwrap()["code"], "session_closed");
    assert_eq!(
        f.changes.get(other.id).unwrap().state,
        ChangeState::Approved
    );
}

/// #269 minor 5: a record renamed into place whose directory sync then
/// fails is the new state, in memory as on disk (as the broker's items
/// are), not an error that leaves memory behind the file.
#[tokio::test]
async fn a_record_in_place_is_the_record_though_unsynced() {
    let f = Fixture::new().await;
    let rec = f.submit(SessionId::new(), "a = 1\n").await;
    let dir = f.dir(rec.id);
    // Write and search, no read: files can be made and renamed in it, but
    // the directory cannot be opened to sync it.
    set_mode(&dir, 0o300);
    if fs::File::open(&dir).is_ok() {
        set_mode(&dir, 0o700);
        eprintln!("skipped: this user opens any directory (root)");
        return;
    }
    let out = f.changes.withdraw(rec.id, Caller::Operator, now()).await;
    set_mode(&dir, 0o700);
    assert_eq!(out.unwrap().state, ChangeState::Withdrawn);
    assert_eq!(f.on_disk(rec.id).state, ChangeState::Withdrawn);
    assert_eq!(f.changes.get(rec.id).unwrap(), f.on_disk(rec.id));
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
        .apply(done.id, &digest_of(&done), Caller::Operator, now())
        .await
        .unwrap();
    // After the activation, which supersedes anything pending before it
    // (the stand-in leaves the store's current as it was, so base 1 is
    // still accepted).
    let pending = f.submit(SessionId::new(), "a = 1\n").await;
    let journaled = f.submit(SessionId::new(), "c = 1\n").await;
    let journaled = f
        .changes
        .withdraw(journaled.id, Caller::Operator, now())
        .await
        .unwrap();
    fs::write(f.dir(journaled.id).join("apply.journal"), b"{}").unwrap();

    let changes = f.reopen();
    assert_eq!(changes.get(pending.id).unwrap(), pending);
    assert_eq!(changes.get(done.id).unwrap(), done);
    assert_eq!(changes.list(None).len(), 3);
    assert_eq!(changes.list(Some(ChangeState::Applied)), vec![done.clone()]);
    let objects = |r: &ChangeRecord| puts(&r.proposal);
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

/// #269 minor 4 (00 §8): `change.json` and the change item's `details`,
/// pinned whole. Random ids are named.
#[tokio::test]
async fn the_record_and_the_item_details_match_their_goldens() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, true);
    let session: SessionId = "7979a783-3202-4c37-81e0-5504bb5f6049".parse().unwrap();
    let rec = f
        .submit_with(
            f.proposal(session, "[tool]\nname = \"x\"\nsummary = \"does x\"\n"),
            &next_start(),
        )
        .await
        .unwrap();
    let approval = approval_of(&rec);
    let names = [
        ("<change>", rec.id.to_string()),
        ("<approval>", approval.to_string()),
    ];
    let stored: Value =
        serde_json::from_slice(&fs::read(f.dir(rec.id).join("change.json")).unwrap()).unwrap();
    golden("change_record.json", &normalized(stored.clone(), &names));
    assert_eq!(serde_json::from_value::<ChangeRecord>(stored).unwrap(), rec);
    let details = f.broker.get(approval).unwrap().details;
    golden("change_approval_details.json", &normalized(details, &names));
}

/// Every state, at its own index: the matrix below cannot quietly stop
/// covering part of the machine.
const ALL: [ChangeState; 11] = [
    ChangeState::Proposed,
    ChangeState::Validated,
    ChangeState::AwaitingApproval,
    ChangeState::Approved,
    ChangeState::Applying,
    ChangeState::Verifying,
    ChangeState::Applied,
    ChangeState::RolledBack,
    ChangeState::Rejected,
    ChangeState::Withdrawn,
    ChangeState::Superseded,
];

#[test]
fn the_state_list_covers_the_whole_machine() {
    for (position, state) in ALL.into_iter().enumerate() {
        let index = match state {
            ChangeState::Proposed => 0,
            ChangeState::Validated => 1,
            ChangeState::AwaitingApproval => 2,
            ChangeState::Approved => 3,
            ChangeState::Applying => 4,
            ChangeState::Verifying => 5,
            ChangeState::Applied => 6,
            ChangeState::RolledBack => 7,
            ChangeState::Rejected => 8,
            ChangeState::Withdrawn => 9,
            ChangeState::Superseded => 10,
        };
        assert_eq!(position, index, "ALL lists {state:?} once, in order");
    }
}

/// #269 minor 4, T08 §6: §4.6's transitions pinned pair by pair. An arrow
/// added, removed or widened in `may_become` fails here by name. Only
/// `approved` reaches `applying`, and nothing leaves a final state.
#[test]
fn the_transition_matrix_is_pinned() {
    use ChangeState as S;
    const ALLOWED: [(ChangeState, ChangeState); 23] = [
        (S::Proposed, S::Validated),
        (S::Proposed, S::Rejected),
        (S::Proposed, S::Withdrawn),
        (S::Proposed, S::Superseded),
        (S::Validated, S::AwaitingApproval),
        (S::Validated, S::Approved),
        (S::Validated, S::Rejected),
        (S::Validated, S::Withdrawn),
        (S::Validated, S::Superseded),
        (S::AwaitingApproval, S::Approved),
        (S::AwaitingApproval, S::Rejected),
        (S::AwaitingApproval, S::Withdrawn),
        (S::AwaitingApproval, S::Superseded),
        (S::Approved, S::Applying),
        // Its item no longer granted (a closed session cancelled it).
        (S::Approved, S::Rejected),
        (S::Approved, S::Withdrawn),
        (S::Approved, S::Superseded),
        (S::Applying, S::Verifying),
        // T08-8 changed nothing: to retry.
        (S::Applying, S::Approved),
        (S::Applying, S::RolledBack),
        (S::Applying, S::Superseded),
        (S::Verifying, S::Applied),
        (S::Verifying, S::RolledBack),
    ];
    for from in ALL {
        for to in ALL {
            let expected = ALLOWED.contains(&(from, to));
            assert_eq!(
                from.may_become(to),
                expected,
                "{from:?} → {to:?} must be {}",
                if expected { "allowed" } else { "refused" }
            );
        }
        assert_eq!(
            from.terminal(),
            !ALLOWED.iter().any(|(f, _)| *f == from),
            "{from:?}"
        );
    }
}

/// T08-9 through the applier (T08-7 part 2a): a verification that failed
/// and was rolled back makes the change `rolled_back`, its approval used
/// (422 `invalid_change`, the reason `verification_failed`). One that
/// failed and could not be rolled back leaves its generation current: the
/// change is `applied`, its result marked `verified: false` with the
/// generation and why, and older changes on the old base are superseded.
#[tokio::test]
async fn verification_outcomes_reach_the_change() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    let session = SessionId::new();
    let rec = f.submit(session, "a = 1\n").await;
    let x = approval_of(&rec);
    f.approve(x).await;
    f.changes.sync(now()).await.unwrap();
    f.apply
        .fail
        .lock()
        .unwrap()
        .push_back("verification_failed");
    let err = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Harness(session), now())
        .await
        .unwrap_err();
    assert_eq!(err.wire(), (422, "invalid_change"));
    let rolled = f.changes.get(rec.id).unwrap();
    assert_eq!(rolled.state, ChangeState::RolledBack);
    assert_eq!(
        rolled.result.as_ref().unwrap()["code"],
        "verification_failed"
    );
    assert!(f.broker.get(x).unwrap().consumed_at.is_some(), "used");

    let rec = f.submit(SessionId::new(), "b = 2\n").await;
    let older = f.submit(SessionId::new(), "c = 3\n").await;
    f.apply
        .fail
        .lock()
        .unwrap()
        .push_back("verification_unrecovered");
    let applied = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Operator, now())
        .await
        .unwrap();
    assert_eq!(applied.state, ChangeState::Applied);
    let result = applied.result.as_ref().unwrap();
    assert_eq!(result["verified"], false);
    assert_eq!(result["code"], "verification_unrecovered");
    assert_eq!(result["generation"], 2);
    assert_eq!(f.on_disk(rec.id).state, ChangeState::Applied);
    assert_eq!(f.audit.last("change.applied").change, Some(rec.id));
    assert_eq!(
        f.changes.get(older.id).unwrap().state,
        ChangeState::Superseded,
        "its generation is current"
    );
}

/// The coordinator's guard 1: an applier that is not wired is asked before
/// anything moves. The approved change stays as it was (not `applying`,
/// on disk and in memory), the applier is never called, its item is
/// neither examined nor used, and nothing is audited; 503
/// `apply_unavailable` (`details.reason` `not_wired`).
#[tokio::test]
async fn an_unwired_applier_moves_nothing() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    let session = SessionId::new();
    let rec = f.submit(session, "a = 1\n").await;
    let x = approval_of(&rec);
    f.approve(x).await;
    f.changes.sync(now()).await.unwrap();
    let before = f.changes.get(rec.id).unwrap();
    assert_eq!(before.state, ChangeState::Approved);
    let audited = f.audit.records.lock().unwrap().len();
    f.apply.unwired.store(true, Ordering::SeqCst);
    let later = now() + TimeDelta::seconds(5);
    let err = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Harness(session), later)
        .await
        .unwrap_err();
    assert_eq!(err.wire(), (503, "apply_unavailable"));
    assert!(
        matches!(&err, ChangeError::Apply { code, .. } if code == "not_wired"),
        "{err:?}"
    );
    assert_eq!(f.changes.get(rec.id).unwrap(), before);
    assert_eq!(f.on_disk(rec.id), before);
    assert!(f.apply.calls.lock().unwrap().is_empty());
    assert_eq!(f.broker.get(x).unwrap().consumed_at, None);
    assert_eq!(f.audit.records.lock().unwrap().len(), audited);
    // `components_not_ready` (the parts not up yet) is the same answer.
    assert_eq!(
        ChangeError::Apply {
            code: "components_not_ready".into(),
            message: String::new(),
        }
        .wire(),
        (503, "apply_unavailable")
    );
}

/// The second half of 00 §4.4's `apply_unavailable` row (coordinator,
/// 2026-12-12): a wired applier that answers `components_not_ready` (the
/// kernel's parts not up yet) puts the change back to `approved`, its item
/// unused, and a second apply goes through.
#[tokio::test]
async fn components_not_ready_leaves_the_change_approved_to_retry() {
    let f = Fixture::new().await;
    f.judge.then(Effect::Ask, false);
    let session = SessionId::new();
    let rec = f.submit(session, "a = 1\n").await;
    let x = approval_of(&rec);
    f.approve(x).await;
    f.changes.sync(now()).await.unwrap();
    f.apply
        .fail
        .lock()
        .unwrap()
        .push_back("components_not_ready");
    let err = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Harness(session), now())
        .await
        .unwrap_err();
    assert_eq!(err.wire(), (503, "apply_unavailable"));
    assert_eq!(f.changes.get(rec.id).unwrap().state, ChangeState::Approved);
    assert_eq!(f.on_disk(rec.id).state, ChangeState::Approved);
    assert_eq!(f.broker.get(x).unwrap().consumed_at, None);
    let done = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Harness(session), now())
        .await
        .unwrap();
    assert_eq!(done.state, ChangeState::Applied);
    assert!(f.broker.get(x).unwrap().consumed_at.is_some());
}

/// #347 review NOTE: `verification_unrecovered` without the generation it
/// made current is refused (500, ADR 0007): the change stays `applying`,
/// for step 8's recovery to settle, and nothing is recorded as applied.
#[tokio::test]
async fn an_unverified_activation_without_its_generation_is_refused() {
    let f = Fixture::new().await;
    let rec = f.submit(SessionId::new(), "a = 1\n").await;
    f.apply
        .fail
        .lock()
        .unwrap()
        .push_back("verification_unrecovered, no generation");
    let err = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Operator, now())
        .await
        .unwrap_err();
    assert_eq!(err.wire(), (500, "internal_error"));
    assert_eq!(f.changes.get(rec.id).unwrap().state, ChangeState::Applying);
    assert_eq!(f.on_disk(rec.id).state, ChangeState::Applying);
    assert!(
        !f.audit
            .of(rec.id)
            .iter()
            .any(|(k, _, _)| *k == "change.applied"),
        "{:?}",
        f.audit.of(rec.id)
    );
}

/// A change left `applying` by a crash, for `recovered`: approved by a
/// person, its apply interrupted after it entered `applying`.
async fn left_applying(f: &Fixture) -> (ChangeRecord, ApprovalId) {
    f.judge.then(Effect::Ask, false);
    let session = SessionId::new();
    let rec = f
        .submit(session, &format!("a = {}\n", SessionId::new()))
        .await;
    let x = approval_of(&rec);
    f.approve(x).await;
    f.changes.sync(now()).await.unwrap();
    f.apply
        .fail
        .lock()
        .unwrap()
        .push_back("verification_unrecovered, no generation");
    f.changes
        .apply(rec.id, &digest_of(&rec), Caller::Harness(session), now())
        .await
        .unwrap_err();
    // As the next start finds it.
    let reopened = f.reopen();
    assert_eq!(reopened.get(rec.id).unwrap().state, ChangeState::Applying);
    (rec, x)
}

/// Step 8's outcomes (#345) settle what a crash left `applying`: an
/// activation (verified or not) is `applied`, by the kernel, its approval
/// used and older changes superseded; a recorded failure is
/// `rolled_back`, its approval used; one never activated is `approved`
/// again, its item unused. Ids of other journals (rollbacks, adoptions)
/// and changes not being applied are skipped.
#[tokio::test]
async fn recovery_settles_what_a_crash_left_applying() {
    let f = Fixture::new().await;
    let (rec, x) = left_applying(&f).await;
    let older = f.submit(SessionId::new(), "older = 1\n").await;
    let settled = f
        .changes
        .recovered(
            rec.id,
            Recovered::Activated {
                generation: g(2),
                previous: g(1),
                verified: false,
            },
            now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.state, ChangeState::Applied);
    let result = settled.result.as_ref().unwrap();
    assert_eq!(
        (result["generation"].clone(), result["verified"].clone()),
        (json!(2), json!(false))
    );
    assert_eq!(f.on_disk(rec.id).state, ChangeState::Applied);
    let applied = f.audit.last("change.applied");
    assert_eq!(
        (applied.change, applied.principal),
        (Some(rec.id), Principal::Kernel)
    );
    assert!(f.broker.get(x).unwrap().consumed_at.is_some());
    assert_eq!(
        f.changes.get(older.id).unwrap().state,
        ChangeState::Superseded
    );

    let (rec, x) = left_applying(&f).await;
    let settled = f
        .changes
        .recovered(
            rec.id,
            Recovered::Activated {
                generation: g(3),
                previous: g(2),
                verified: true,
            },
            now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.result.as_ref().unwrap().get("verified"), None);
    assert!(f.broker.get(x).unwrap().consumed_at.is_some());

    let (rec, x) = left_applying(&f).await;
    let settled = f
        .changes
        .recovered(
            rec.id,
            Recovered::RolledBack {
                failures: vec!["service.ready:web".into()],
            },
            now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.state, ChangeState::RolledBack);
    assert_eq!(
        settled.result.as_ref().unwrap()["failures"][0],
        "service.ready:web"
    );
    assert!(f.broker.get(x).unwrap().consumed_at.is_some());

    let (rec, x) = left_applying(&f).await;
    let settled = f
        .changes
        .recovered(rec.id, Recovered::NotActivated, now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.state, ChangeState::Approved);
    assert_eq!(f.broker.get(x).unwrap().consumed_at, None, "for the retry");
}

/// Ids of other journals (a rollback's, an adoption's) and changes not
/// being applied are skipped by `recovered`: nothing moves.
#[tokio::test]
async fn recovery_skips_what_is_not_being_applied() {
    let f = Fixture::new().await;
    let (rec, _) = left_applying(&f).await;
    f.changes
        .recovered(rec.id, Recovered::NotActivated, now())
        .await
        .unwrap();
    assert_eq!(
        f.changes
            .recovered(ChangeId::new(), Recovered::NotActivated, now())
            .await
            .unwrap(),
        None
    );
    let before = f.changes.get(rec.id).unwrap();
    assert_eq!(
        f.changes
            .recovered(
                rec.id,
                Recovered::Activated {
                    generation: g(9),
                    previous: g(8),
                    verified: true
                },
                now()
            )
            .await
            .unwrap(),
        None
    );
    assert_eq!(f.changes.get(rec.id).unwrap(), before);
}

/// T08 §4.14: the content kept of changes that did not take effect is
/// capped: past it `admit` refuses (429) before anything is staged; once
/// those records are retained away there is room again.
#[tokio::test]
async fn refused_content_is_capped() {
    let f = Fixture::new().await;
    let changes = f.reopen().with_refused_cap(16);
    changes.admit(Submitter::Harness, now()).unwrap();
    for n in 0..3 {
        f.judge.then(Effect::Deny, false);
        let p = f.proposal_by(Some(SessionId::new()), &format!("refused_{n} = 1\n"));
        let preview = f.preview(&p);
        let rec = changes.submit(p, &ok(), &preview, now()).await.unwrap();
        assert_eq!(rec.state, ChangeState::Rejected);
    }
    let err = changes.admit(Submitter::Harness, now()).unwrap_err();
    assert_eq!(err.wire(), (429, "limit_exceeded"));
    assert!(matches!(err, ChangeError::TooMuchRefused(..)), "{err:?}");
    // The operator is not locked out by what the harness filled.
    changes.admit(Submitter::Operator, now()).unwrap();
    // Past the keep they no longer count.
    let later = now() + TimeDelta::days(8);
    changes.admit(Submitter::Harness, later).unwrap();
}

/// The boot seam (#345): step 8's per-change outcomes are handed over in
/// one list right after the service opens; ids it does not know (other
/// journals) are skipped and the rest settled.
#[tokio::test]
async fn the_boot_seam_settles_each_outcome() {
    let f = Fixture::new().await;
    let (rec, _) = left_applying(&f).await;
    andromeda_daemon::change_routes::settle_recovered(
        &f.changes,
        vec![
            (ChangeId::new(), Recovered::NotActivated),
            (rec.id, Recovered::NotActivated),
        ],
        now(),
    )
    .await;
    assert_eq!(f.changes.get(rec.id).unwrap().state, ChangeState::Approved);
}

/// #345 review: what a crash left being applied is settled from the store
/// (`outcome_of`), for every such change and only those; one it cannot
/// tell about stays.
#[tokio::test]
async fn changes_still_being_applied_are_settled_from_the_store() {
    let f = Fixture::new().await;
    let (told, _) = left_applying(&f).await;
    let (untold, _) = left_applying(&f).await;
    f.judge.then(Effect::Allow, false);
    let other = f.submit(SessionId::new(), "b = 1\n").await;
    let asked = std::sync::Mutex::new(Vec::new());
    andromeda_daemon::change_routes::settle_stuck(
        &f.changes,
        |id| {
            asked.lock().unwrap().push(id);
            (id == told.id).then_some(Recovered::NotActivated)
        },
        now(),
    )
    .await;
    assert_eq!(f.changes.get(told.id).unwrap().state, ChangeState::Approved);
    assert_eq!(
        f.changes.get(untold.id).unwrap().state,
        ChangeState::Applying
    );
    let asked = asked.into_inner().unwrap();
    assert!(
        !asked.contains(&other.id),
        "only changes being applied are asked about"
    );
    assert_eq!(asked.len(), 2);
}

/// #409 review: `apply` follows its change's item before it looks at the
/// change's state, so a decision no follower passed on (here the broker
/// has none: another path, or the periodic follow not yet run) counts.
/// Approved: applied. Denied: refused as finished, its record `rejected`.
#[tokio::test]
async fn apply_follows_the_item_before_the_state() {
    let f = Fixture::new().await;
    let session = SessionId::new();
    f.judge.then(Effect::Ask, false);
    let rec = f.submit(session, "a = 1\n").await;
    f.approve(approval_of(&rec)).await;
    assert_eq!(
        f.changes.get(rec.id).unwrap().state,
        ChangeState::AwaitingApproval,
        "no follower here"
    );
    let done = f
        .changes
        .apply(rec.id, &digest_of(&rec), Caller::Operator, now())
        .await
        .unwrap();
    assert_eq!(done.state, ChangeState::Applied);

    f.judge.then(Effect::Ask, false);
    let denied = f.submit(session, "b = 1\n").await;
    let approval = approval_of(&denied);
    let digest = f.broker.get(approval).unwrap().digest;
    f.broker
        .decide(approval, decide(Decision::Deny, &digest), now())
        .await
        .unwrap();
    assert_eq!(
        f.changes
            .apply(denied.id, &digest_of(&denied), Caller::Operator, now())
            .await,
        Err(ChangeError::Finished("rejected"))
    );
    let denied = f.changes.get(denied.id).unwrap();
    assert_eq!(denied.result.as_ref().unwrap()["state"], "denied");
    assert_eq!(f.apply.calls.lock().unwrap().len(), 1);
}

/// #426 review: a closed session's items cancelled before one failed to
/// be written still move their changes; the error is returned after.
#[tokio::test]
async fn a_cancel_cut_short_still_moves_what_it_cancelled() {
    let f = Fixture::new().await;
    let follower: Arc<dyn andromeda_daemon::approvals::ChangeFollower> =
        Arc::new(f.changes.clone());
    f.broker.follow_changes(Arc::downgrade(&follower));
    let session = SessionId::new();
    let mut recs = Vec::new();
    for content in ["a = 1\n", "b = 1\n"] {
        f.judge.then(Effect::Ask, false);
        recs.push(f.submit(session, content).await);
    }
    f.audit.fail_after("approval.cancelled", 1);
    assert!(f.broker.cancel_session(session, now()).await.is_err());
    let states: Vec<ChangeState> = recs
        .iter()
        .map(|r| f.changes.get(r.id).unwrap().state)
        .collect();
    assert_eq!(
        states
            .iter()
            .filter(|s| **s == ChangeState::Rejected)
            .count(),
        1,
        "{states:?}"
    );
    assert!(states.contains(&ChangeState::AwaitingApproval));
}

/// A change applied as `recovered` says, `verified` or not.
async fn applied(f: &Fixture, verified: bool) -> ChangeRecord {
    let (rec, _) = left_applying(f).await;
    f.changes
        .recovered(
            rec.id,
            Recovered::Activated {
                generation: g(2),
                previous: g(1),
                verified,
            },
            now(),
        )
        .await
        .unwrap()
        .unwrap()
}

fn rolled_back() -> Recovered {
    Recovered::RolledBack {
        failures: vec!["lisa.health".into()],
    }
}

/// Coordinator 2026-12-13 (#378 re-review): an `applied` change whose
/// generation stayed current unverified, and which the next start rolled
/// back (step 8's `failed_current`), is `rolled_back`, not left `applied`:
/// the one exception to a final state never changing. Its result keeps
/// the generation it made; the kernel records `change.rejected`.
#[tokio::test]
async fn an_unverified_applied_change_a_start_rolled_back_is_rolled_back() {
    let f = Fixture::new().await;
    let rec = applied(&f, false).await;
    let settled = f
        .changes
        .recovered(rec.id, rolled_back(), now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.state, ChangeState::RolledBack);
    let result = settled.result.as_ref().unwrap();
    assert_eq!(result["generation"], json!(2));
    assert_eq!(result["failures"][0], "lisa.health");
    assert_eq!(result["rolled_back_at"], "start");
    assert_eq!(f.on_disk(rec.id).state, ChangeState::RolledBack);
    let entry = f.audit.last("change.rejected");
    assert_eq!(
        (entry.change, entry.principal),
        (Some(rec.id), Principal::Kernel)
    );
    // Once: rolled back stays rolled back.
    assert_eq!(
        f.changes
            .recovered(rec.id, rolled_back(), now())
            .await
            .unwrap(),
        None
    );
}

/// Adversarial: an applied change that verified is never moved by a
/// recovery, rolled back or otherwise (a person's rollback is a change of
/// its own).
#[tokio::test]
async fn a_verified_applied_change_is_never_rolled_back_by_recovery() {
    let f = Fixture::new().await;
    let rec = applied(&f, true).await;
    let before = f.changes.get(rec.id).unwrap();
    assert_eq!(
        f.changes
            .recovered(rec.id, rolled_back(), now())
            .await
            .unwrap(),
        None
    );
    assert_eq!(f.changes.get(rec.id).unwrap(), before);
}

/// Even when this start's own list is lost (a crash after step 8), the
/// store's answer settles an unverified applied change it says was rolled
/// back; any other answer leaves it, and verified ones are not asked about.
#[tokio::test]
async fn an_unverified_applied_change_is_settled_from_the_store() {
    let f = Fixture::new().await;
    let back = applied(&f, false).await;
    let stands = applied(&f, false).await;
    let verified = applied(&f, true).await;
    let asked = std::sync::Mutex::new(Vec::new());
    andromeda_daemon::change_routes::settle_stuck(
        &f.changes,
        |id| {
            asked.lock().unwrap().push(id);
            Some(if id == back.id {
                rolled_back()
            } else {
                Recovered::Activated {
                    generation: g(2),
                    previous: g(1),
                    verified: false,
                }
            })
        },
        now(),
    )
    .await;
    assert_eq!(
        f.changes.get(back.id).unwrap().state,
        ChangeState::RolledBack
    );
    assert_eq!(
        f.changes.get(stands.id).unwrap().state,
        ChangeState::Applied
    );
    assert!(!asked.into_inner().unwrap().contains(&verified.id));
}

/// #467 (coordinator, 2026-12-14): an unverified applied change whose
/// generation another activation superseded during the start's verification
/// keeps `verified: false` and says why (`reason: "superseded_at_start"`),
/// so it is not taken for a failure; one verified already is left.
#[tokio::test]
async fn a_change_superseded_at_the_start_says_so() {
    let f = Fixture::new().await;
    let rec = applied(&f, false).await;
    let done = f
        .changes
        .superseded_at_start(rec.id, now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(done.state, ChangeState::Applied);
    let result = done.result.as_ref().unwrap();
    assert_eq!(result["verified"], json!(false));
    assert_eq!(result["reason"], "superseded_at_start");
    assert_eq!(result["generation"], json!(2));
    assert_eq!(
        f.on_disk(rec.id).result.unwrap()["reason"],
        "superseded_at_start"
    );
    let verified = applied(&f, true).await;
    assert_eq!(
        f.changes
            .superseded_at_start(verified.id, now())
            .await
            .unwrap(),
        None
    );
    assert_eq!(f.on_disk(verified.id).result.unwrap().get("reason"), None);
}

/// #395 review: an unverified applied change whose generation the start's
/// verification passed says `verified: true` from then on, so it is not
/// taken for unverified at every later start; anything else is left.
#[tokio::test]
async fn a_change_verified_at_the_start_says_so() {
    let f = Fixture::new().await;
    let rec = applied(&f, false).await;
    let done = f
        .changes
        .verified_at_start(rec.id, now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(done.state, ChangeState::Applied);
    let result = done.result.as_ref().unwrap();
    assert_eq!(result["verified"], json!(true));
    assert_eq!(result["verified_at"], "start");
    assert_eq!(result.get("code"), None);
    assert_eq!(result["generation"], json!(2));
    assert_eq!(f.on_disk(rec.id).result.unwrap()["verified"], json!(true));
    // Not again, and never for one verified already.
    assert_eq!(
        f.changes.verified_at_start(rec.id, now()).await.unwrap(),
        None
    );
    let verified = applied(&f, true).await;
    assert_eq!(
        f.changes
            .verified_at_start(verified.id, now())
            .await
            .unwrap(),
        None
    );
}
