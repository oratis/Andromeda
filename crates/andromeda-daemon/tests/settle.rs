#![cfg(unix)]
//! T04-11 part 2: `settle` around a real T08-8 apply (T08 §4.8 steps
//! 8–10). The journal goes only once the verification's result is in
//! `meta.json` (#282 review); a recorded failure rolls back, only while the
//! failed generation is current; and each step's failure is injected
//! (T04 §8): the store lock, reading the facts, a reload, a check,
//! recording the result, removing the journal, the rollback, its audit
//! record, and the rollback's own verification and record.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{ChangeId, GenerationId, SessionId};
use andromeda_daemon::activation::{Parts, Ports, Settle, Settled, settle};
use andromeda_daemon::approvals::{ApprovalAudit, AuditEntry};
use andromeda_daemon::reload::{
    CheckPorts, GatewayReloaded, PolicyReloaded, PortFuture, ReloadPorts,
};
use andromeda_harness::apply::{
    Applied, ApplyLayout, Groups, JOURNAL, NoPackages, Request, acknowledge, apply,
};
use andromeda_harness::change::{ChangeRequest, Submitter, propose};
use andromeda_harness::reload::Check;
use andromeda_harness::store::{GenerationStore, Source};
use andromeda_harness::view::{Layout, ensure_active};
use andromeda_lisa::{Owners, prepare_lisa_home};
use chrono::Utc;
use serde_json::{Value, json};

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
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

const WEB: &str = "schema = 1\nname = \"web\"\naccount = \"tool\"\nargv = [\"/usr/bin/web\"]\n\
                   cwd = \"/workspace\"\nprofile = \"desktop\"\n";

fn put(path: &str, content: &str) -> Value {
    json!({"op": "put", "domain": "andromeda", "path": path, "mode": "0644",
           "content_b64": b64(content.as_bytes())})
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Root ignores modes: the tests that make a directory unwritable skip.
fn root() -> bool {
    rustix::process::geteuid().is_root()
}

/// A started home, as T08-8's tests make it: the factory layer, generation
/// 1 active, `LISA_HOME` prepared.
struct Home {
    dir: tempfile::TempDir,
    store: GenerationStore,
    layout: ApplyLayout,
}

impl Drop for Home {
    /// What a test made unwritable, writable again, so it can go.
    fn drop(&mut self) {
        let _ = std::process::Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(self.dir.path())
            .status();
    }
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let factory = root.join("lib/defaults/harness");
        fs::create_dir_all(&factory).unwrap();
        fs::write(factory.join("harness.toml"), "schema = 1\n").unwrap();
        let view = Layout {
            factory_harness: factory,
            factory_lisa: root.join("lib/defaults/lisa-plugin"),
            views: root.join("home/harness.d"),
            link: root.join("home/harness"),
        };
        let lisa = root.join("home/lisa");
        fs::create_dir_all(&lisa).unwrap();
        let gid = fs::metadata(&lisa).unwrap().gid();
        prepare_lisa_home(
            &lisa,
            &Owners {
                kernel_uid: rustix::process::geteuid().as_raw(),
                kernel_gid: gid,
                harness_gid: gid,
            },
        )
        .unwrap();
        fs::create_dir_all(root.join("home/kernel")).unwrap();
        let store = GenerationStore::open(&root.join("home/generations")).unwrap();
        ensure_active(&store, &view, Utc::now()).unwrap();
        let layout = ApplyLayout {
            view,
            lisa_home: lisa,
            changes: root.join("home/kernel/changes"),
            groups: Groups {
                kernel: gid,
                harness: gid,
            },
        };
        Self { dir, store, layout }
    }

    /// T08-8's apply on `base`, the journal left for `settle`.
    fn apply(&self, base: u64, operations: &[Value]) -> Applied {
        let request: ChangeRequest = serde_json::from_value(json!({
            "base_generation": base,
            "title": "a change",
            "rationale": "asked for",
            "session": SessionId::new(),
            "operations": operations,
        }))
        .unwrap();
        let proposal =
            propose(&self.store, &self.layout.view, &request, Submitter::Harness).unwrap();
        let change = ChangeId::new();
        apply(
            &self.store,
            &self.layout,
            &Request {
                change: &change,
                proposal: &proposal,
                expected_digest: &proposal.digest,
                tainted: false,
                now: Utc::now(),
            },
            &NoPackages,
        )
        .unwrap()
    }

    fn journals(&self) -> usize {
        fs::read_dir(&self.layout.changes).map_or(0, |d| {
            d.filter(|e| e.as_ref().unwrap().path().join(JOURNAL).exists())
                .count()
        })
    }

    fn generation_dir(&self, n: u64) -> PathBuf {
        self.store.root().join(format!("{n:06}"))
    }

    fn current(&self) -> GenerationId {
        self.store.pointers().unwrap().current.unwrap()
    }

    fn verify_ok(&self, n: u64) -> Option<bool> {
        self.store.meta(g(n)).unwrap().verify.map(|v| v.ok)
    }

    async fn settle(&self, parts: &FakeParts, applied: &Applied, audit: &Arc<Audit>) -> Settled {
        let s = Settle {
            store: self.store.clone(),
            layout: self.layout.clone(),
            packages: Arc::new(NoPackages),
            audit: Arc::clone(audit) as Arc<dyn ApprovalAudit>,
            apt_deferred: false,
        };
        settle(&s, parts, applied, Utc::now()).await
    }
}

/// The audit log; refuses every record when `fail`.
#[derive(Default)]
struct Audit {
    entries: Mutex<Vec<AuditEntry>>,
    fail: bool,
}

impl ApprovalAudit for Audit {
    fn record(&self, event: AuditEntry) -> PortFuture<'_, Result<u64, String>> {
        let answer = if self.fail {
            Err("disk full".to_owned())
        } else {
            let mut entries = self.entries.lock().unwrap();
            entries.push(event);
            Ok(entries.len() as u64)
        };
        Box::pin(async move { answer })
    }
}

impl Audit {
    fn kinds(&self) -> Vec<&'static str> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.kind)
            .collect()
    }
}

type Hook = Box<dyn Fn(GenerationId) + Send + Sync>;

/// Records each call, with the journals there are when a generation's
/// ports are made (under the store's lock), and runs `hook` then. Fails
/// the calls named `"<generation>:<call>"` (`"2:start:web"`, `"3:check
/// service.ready:web"`).
struct FakeParts {
    changes: PathBuf,
    fail: BTreeSet<String>,
    hook: Hook,
    calls: Mutex<Vec<String>>,
}

impl FakeParts {
    fn new(home: &Home, fail: &[&str]) -> Self {
        Self::with_hook(home, fail, Box::new(|_| {}))
    }

    fn with_hook(home: &Home, fail: &[&str], hook: Hook) -> Self {
        Self {
            changes: home.layout.changes.clone(),
            fail: fail.iter().map(|s| (*s).to_owned()).collect(),
            hook,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

struct FakePorts<'a> {
    parts: &'a FakeParts,
    generation: GenerationId,
}

impl FakePorts<'_> {
    fn answer<T: Send + 'static>(&self, call: String, ok: T) -> PortFuture<'_, Result<T, String>> {
        let fail = self
            .parts
            .fail
            .contains(&format!("{}:{call}", self.generation));
        self.parts.calls.lock().unwrap().push(call.clone());
        Box::pin(async move {
            if fail {
                Err(format!("{call} failed"))
            } else {
                Ok(ok)
            }
        })
    }
}

impl Parts for FakeParts {
    fn ports(&self, generation: GenerationId) -> Box<dyn Ports + '_> {
        let journals = fs::read_dir(&self.changes).map_or(0, |d| {
            d.filter(|e| e.as_ref().unwrap().path().join(JOURNAL).exists())
                .count()
        });
        self.calls
            .lock()
            .unwrap()
            .push(format!("ports {generation} journals={journals}"));
        (self.hook)(generation);
        Box::new(FakePorts {
            parts: self,
            generation,
        })
    }

    fn settled(&self, generation: GenerationId) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("settled {generation}"));
    }
}

impl ReloadPorts for FakePorts<'_> {
    fn policy(&self) -> PortFuture<'_, Result<PolicyReloaded, String>> {
        self.answer("policy".into(), PolicyReloaded::default())
    }
    fn gateway(&self) -> PortFuture<'_, Result<GatewayReloaded, String>> {
        self.answer("gateway".into(), GatewayReloaded::default())
    }
    fn stop_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.answer(format!("stop:{name}"), ())
    }
    fn restart_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.answer(format!("restart:{name}"), ())
    }
    fn start_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.answer(format!("start:{name}"), ())
    }
    fn schedules(&self) -> PortFuture<'_, Result<(), String>> {
        self.answer("schedules".into(), ())
    }
    fn tools(&self) -> PortFuture<'_, Result<(), String>> {
        self.answer("tools".into(), ())
    }
    fn ui_panels(&self) -> PortFuture<'_, Result<(), String>> {
        self.answer("ui_panels".into(), ())
    }
    fn restart_channels(&self) -> PortFuture<'_, Result<(), String>> {
        self.answer("channels".into(), ())
    }
    fn restart_lisa(&self) -> PortFuture<'_, Result<(), String>> {
        self.answer("lisa".into(), ())
    }
}

impl CheckPorts for FakePorts<'_> {
    fn route_key_stored(&self) -> bool {
        false
    }
    fn run(&self, check: Check, _limit: Duration) -> PortFuture<'_, Result<(), String>> {
        self.answer(format!("check {}", check.name()), ())
    }
}

/// #282 review: steps 8 and 9 run with the journal still there, the
/// result goes into `meta.json`, and only then is the activation
/// acknowledged and the generation settled.
#[tokio::test]
async fn the_journal_stays_until_the_verification_is_recorded() {
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    assert_eq!(applied.generation, g(2));
    let parts = FakeParts::new(&home, &[]);
    let audit = Arc::new(Audit::default());

    let settled = home.settle(&parts, &applied, &audit).await;

    let Settled::Verified(v) = settled else {
        panic!("{settled:?}");
    };
    assert!(v.result.ok);
    assert_eq!(
        parts.calls(),
        [
            "ports 2 journals=1",
            "start:web",
            "check service.ready:web",
            "settled 2"
        ]
    );
    assert_eq!(home.journals(), 0, "acknowledged once verified");
    let verify = home.store.meta(g(2)).unwrap().verify.unwrap();
    assert!(verify.ok);
    assert_eq!(verify.checks.len(), 1);
    assert_eq!(verify.checks[0].name, "service.ready:web");
    assert_eq!(home.current(), g(2));
    assert_eq!(audit.kinds(), Vec::<&str>::new());
}

/// A failed check rolls back to generation 1's content as generation 3
/// (T08-11, proposer `system`), audited `generation.rolled_back` with
/// the failures; generation 2 keeps its failed result, generation 3 is
/// reloaded and verified in turn; both journals go, each only after its
/// generation's result was recorded.
#[tokio::test]
async fn a_failed_check_rolls_back_and_settles_that() {
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    let parts = FakeParts::new(&home, &["2:check service.ready:web"]);
    let audit = Arc::new(Audit::default());

    let settled = home.settle(&parts, &applied, &audit).await;

    let Settled::RolledBack {
        failed,
        generation,
        again,
    } = settled
    else {
        panic!("{settled:?}");
    };
    assert_eq!(generation, g(3));
    assert_eq!(failed.failures.len(), 1);
    assert_eq!(failed.failures[0].0, "service.ready:web");
    assert!(again.result.ok, "{again:?}");
    assert_eq!(
        parts.calls(),
        [
            "ports 2 journals=1",
            "start:web",
            "check service.ready:web",
            // Generation 2's journal went with its failed result recorded
            // (T08-11 refuses to run while one is pending); 3's is there.
            "ports 3 journals=1",
            "stop:web",
            "settled 3"
        ]
    );
    assert_eq!(home.journals(), 0);
    assert_eq!(home.current(), g(3));
    let meta = home.store.meta(g(3)).unwrap();
    assert_eq!(meta.source, Source::Rollback { to: g(1) });
    assert_eq!(meta.proposer, "system");
    assert_eq!(home.verify_ok(3), Some(true));
    assert_eq!(home.verify_ok(2), Some(false));

    let entries = audit.entries.lock().unwrap();
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.kind, "generation.rolled_back");
    assert_eq!(e.change, Some(applied.change));
    assert_eq!(e.generation, Some(g(3)));
    assert_eq!(e.data["from"], 2);
    assert_eq!(e.data["to"], 3);
    assert_eq!(e.data["content_of"], 1);
    assert_eq!(e.data["reason"], "verification_failed");
    assert_eq!(e.data["failures"][0]["check"], "service.ready:web");
}

/// A reload that fails fails the verification like a check (T08 §4.8
/// "记入验证结果"), and rolls back.
#[tokio::test]
async fn a_failed_reload_rolls_back() {
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    let parts = FakeParts::new(&home, &["2:start:web"]);
    let audit = Arc::new(Audit::default());
    let settled = home.settle(&parts, &applied, &audit).await;
    let Settled::RolledBack { failed, .. } = settled else {
        panic!("{settled:?}");
    };
    assert_eq!(failed.failures[0].0, "reload.service.start:web");
    assert_eq!(home.current(), g(3));
    assert_eq!(home.verify_ok(2), Some(false));
}

/// What the steps need cannot be read (a `harness.toml` that does not
/// parse): a failure, recorded, and rolled back; no port is asked.
#[tokio::test]
async fn facts_that_cannot_be_read_roll_back() {
    let home = Home::new();
    let applied = home.apply(
        1,
        &[put("harness.toml", "schema = 1\n[verify]\nnope = 1\n")],
    );
    let parts = FakeParts::new(&home, &[]);
    let audit = Arc::new(Audit::default());
    let settled = home.settle(&parts, &applied, &audit).await;
    let Settled::RolledBack { failed, again, .. } = settled else {
        panic!("{settled:?}");
    };
    assert_eq!(failed.failures[0].0, "verify.read");
    assert!(again.result.ok, "{again:?}");
    assert_eq!(home.verify_ok(2), Some(false));
    assert_eq!(home.current(), g(3));
    assert!(
        !parts.calls().iter().any(|c| c.starts_with("ports 2")),
        "{:?}",
        parts.calls()
    );
}

/// The store's lock cannot be taken: nothing is verified or recorded, so
/// the journal stays (the next start sees an activation never verified)
/// and nothing is rolled back.
#[tokio::test]
async fn no_lock_keeps_the_journal() {
    if root() {
        return;
    }
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    mode(&home.store.root().join(".lock"), 0o000);
    let parts = FakeParts::new(&home, &[]);
    let audit = Arc::new(Audit::default());
    let settled = home.settle(&parts, &applied, &audit).await;
    let Settled::Unrecovered { failed, .. } = settled else {
        panic!("{settled:?}");
    };
    assert_eq!(failed.failures[0].0, "verify.lock");
    assert_eq!(home.journals(), 1);
    assert_eq!(home.current(), g(2));
    assert_eq!(home.verify_ok(2), None);
    assert_eq!(parts.calls(), Vec::<String>::new());
}

/// A failed result that cannot be recorded keeps the journal, and
/// nothing is rolled back: the next start sees an activation never
/// verified.
#[tokio::test]
async fn a_failure_that_cannot_be_recorded_keeps_the_journal() {
    if root() {
        return;
    }
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    let dir = home.generation_dir(2);
    let parts = FakeParts::with_hook(
        &home,
        &["2:check service.ready:web"],
        Box::new(move |_| mode(&dir, 0o500)),
    );
    let audit = Arc::new(Audit::default());
    let settled = home.settle(&parts, &applied, &audit).await;
    let Settled::Unrecovered { failed, why } = settled else {
        panic!("{settled:?}");
    };
    assert!(why.contains("could not be recorded"), "{why}");
    assert!(failed.failures.iter().any(|(n, _)| n == "verify.record"));
    assert_eq!(home.journals(), 1);
    assert_eq!(home.current(), g(2));
    assert_eq!(home.verify_ok(2), None);
}

/// A passed result that cannot be recorded is a failure too: it rolls
/// back rather than leave a current generation with no result.
#[tokio::test]
async fn a_pass_that_cannot_be_recorded_is_no_pass() {
    if root() {
        return;
    }
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    let dir = home.generation_dir(2);
    let parts = FakeParts::with_hook(&home, &[], Box::new(move |_| mode(&dir, 0o500)));
    let audit = Arc::new(Audit::default());
    let settled = home.settle(&parts, &applied, &audit).await;
    let Settled::Unrecovered { failed, .. } = settled else {
        panic!("{settled:?}");
    };
    assert!(!failed.result.ok);
    assert_eq!(home.journals(), 1, "kept: nothing recorded");
}

/// The journal of a recorded failure cannot be removed: no rollback can
/// run (T08-11 refuses), so none is tried, and the journal stays.
#[tokio::test]
async fn a_journal_that_cannot_go_stops_the_rollback() {
    if root() {
        return;
    }
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    let dir = home.layout.changes.join(applied.change.to_string());
    let parts = FakeParts::with_hook(
        &home,
        &["2:check service.ready:web"],
        Box::new(move |_| mode(&dir, 0o500)),
    );
    let audit = Arc::new(Audit::default());
    let settled = home.settle(&parts, &applied, &audit).await;
    let Settled::Unrecovered { why, .. } = settled else {
        panic!("{settled:?}");
    };
    assert!(why.contains("journal could not be removed"), "{why}");
    assert_eq!(home.journals(), 1);
    assert_eq!(home.current(), g(2));
    assert_eq!(home.verify_ok(2), Some(false));
}

/// T08-11 refuses the rollback (its target is gone): the failed
/// generation stays current with its failed result, and nothing is
/// audited as rolled back.
#[tokio::test]
async fn a_refused_rollback_is_unrecovered() {
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    let target = home.generation_dir(1);
    let parts = FakeParts::with_hook(
        &home,
        &["2:check service.ready:web"],
        Box::new(move |_| {
            let _ = fs::remove_dir_all(&target);
        }),
    );
    let audit = Arc::new(Audit::default());
    let settled = home.settle(&parts, &applied, &audit).await;
    let Settled::Unrecovered { why, .. } = settled else {
        panic!("{settled:?}");
    };
    assert!(why.contains("does not exist"), "{why}");
    assert_eq!(home.current(), g(2));
    assert_eq!(home.verify_ok(2), Some(false));
    assert_eq!(audit.kinds(), Vec::<&str>::new());
}

/// #340 review: another activation made current after the failed one's
/// journal went is not undone. The rollback is made only while the
/// failed generation is current (checked under T08-11's lock).
#[tokio::test]
async fn a_superseded_generation_is_not_rolled_back() {
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    // Another change becomes current first (its journal set aside so the
    // apply may run, then put back for `settle`).
    let journal = home
        .layout
        .changes
        .join(applied.change.to_string())
        .join(JOURNAL);
    let aside = home.dir.path().join("aside.journal");
    fs::rename(&journal, &aside).unwrap();
    let other = home.apply(
        2,
        &[put("services/other.toml", &WEB.replace("web", "other"))],
    );
    acknowledge(&home.layout, &other.change).unwrap();
    fs::rename(&aside, &journal).unwrap();
    assert_eq!(home.current(), g(3));

    let parts = FakeParts::new(&home, &["2:check service.ready:web"]);
    let audit = Arc::new(Audit::default());
    let settled = home.settle(&parts, &applied, &audit).await;

    let Settled::Superseded { failed, current } = settled else {
        panic!("{settled:?}");
    };
    assert_eq!(current, g(3));
    assert!(!failed.result.ok);
    assert_eq!(home.current(), g(3), "the other change stands");
    assert_eq!(
        home.store.list().unwrap().last(),
        Some(&g(3)),
        "no rollback made"
    );
    assert_eq!(home.verify_ok(2), Some(false));
    assert_eq!(home.journals(), 0);
    assert_eq!(audit.kinds(), Vec::<&str>::new());
}

/// The rollback's activation record cannot be written: the rollback
/// stands (it has happened), and its journal stays for the next start to
/// record it.
#[tokio::test]
async fn an_unrecorded_rollback_keeps_its_journal() {
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    let parts = FakeParts::new(&home, &["2:check service.ready:web"]);
    let audit = Arc::new(Audit {
        fail: true,
        ..Audit::default()
    });
    let settled = home.settle(&parts, &applied, &audit).await;
    let Settled::RolledBack { generation, .. } = settled else {
        panic!("{settled:?}");
    };
    assert_eq!(generation, g(3));
    assert_eq!(home.current(), g(3));
    assert_eq!(home.journals(), 1, "the rollback's");
    assert_eq!(home.verify_ok(3), Some(true));
}

/// The rollback fails its own verification: recorded, its journal goes,
/// and nothing rolls back again (that would bring the failed content
/// back).
#[tokio::test]
async fn a_rollback_that_fails_its_verification_stays() {
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    let parts = FakeParts::new(&home, &["2:check service.ready:web", "3:stop:web"]);
    let audit = Arc::new(Audit::default());
    let settled = home.settle(&parts, &applied, &audit).await;
    let Settled::RolledBack { again, .. } = settled else {
        panic!("{settled:?}");
    };
    assert!(!again.result.ok);
    assert_eq!(again.failures[0].0, "reload.service.stop:web");
    assert_eq!(home.current(), g(3));
    assert_eq!(home.verify_ok(3), Some(false));
    assert_eq!(home.journals(), 0);
    assert_eq!(home.store.list().unwrap().last(), Some(&g(3)));
}

/// #340 review: the rollback's own result cannot be recorded: its
/// journal stays, as for the first verification, so the next start sees
/// a rollback never verified rather than an ordinary generation.
#[tokio::test]
async fn a_rollback_whose_result_cannot_be_recorded_keeps_its_journal() {
    if root() {
        return;
    }
    let home = Home::new();
    let applied = home.apply(1, &[put("services/web.toml", WEB)]);
    let dir = home.generation_dir(3);
    let parts = FakeParts::with_hook(
        &home,
        &["2:check service.ready:web"],
        Box::new(move |generation| {
            if generation == g(3) {
                mode(&dir, 0o500);
            }
        }),
    );
    let audit = Arc::new(Audit::default());
    let settled = home.settle(&parts, &applied, &audit).await;
    let Settled::RolledBack { again, .. } = settled else {
        panic!("{settled:?}");
    };
    assert!(again.failures.iter().any(|(n, _)| n == "verify.record"));
    assert_eq!(home.current(), g(3));
    assert_eq!(home.verify_ok(3), None);
    assert_eq!(home.journals(), 1, "the rollback's stays");
    assert_eq!(audit.kinds(), ["generation.rolled_back"]);
}
