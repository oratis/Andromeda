#![cfg(unix)]
//! T04-11 part 2: the reload after a generation is activated. `settle`
//! around a real T08-8 apply (the journal acknowledged only after the
//! verification is recorded, the rollback when it fails), and the
//! kernel's own ports: the policy engine, the supervisor's services, the
//! checks, and the ports of other tracks, which fail saying why.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{
    ChangeId, GenerationId, InstallLayout, NetworkNeed, Paths, PathsConfig, SessionId,
};
use andromeda_daemon::activation::{KernelParts, Parts, Ports, Settle, Settled, missing, settle};
use andromeda_daemon::approvals::{ApprovalAudit, AuditEntry};
use andromeda_daemon::kernel::BootContext;
use andromeda_daemon::reload::{
    CheckPorts, GatewayReloaded, PolicyReloaded, PortFuture, ReloadPorts,
};
use andromeda_daemon::supervisor::{
    BasicRequests, BoxFut, ExitInfo, Launch, ServiceAudit, ServiceEvent, ServiceProcess,
    ServiceRequests, ServiceState, Supervisor, SupervisorConfig,
};
use andromeda_executor::proto::{Requirements, Signal, SpawnRequest};
use andromeda_harness::apply::{Applied, ApplyLayout, Groups, JOURNAL, NoPackages, Request, apply};
use andromeda_harness::change::{ChangeRequest, Proposal, Submitter, propose};
use andromeda_harness::reload::Check;
use andromeda_harness::store::{GenerationStore, Source};
use andromeda_harness::view::{Layout, ensure_active};
use andromeda_harness::{ServiceManifest, ServiceSource};
use andromeda_lisa::{Owners, prepare_lisa_home};
use andromeda_policy::{PathVars, RuleSet, RuleSource};
use andromeda_runtime::sessions::KernelContext as _;
use chrono::Utc;
use serde_json::{Value, json};
use tokio::sync::mpsc;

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

// ---- settle, around a real apply ----

/// A started home, as T08-8's tests make it: the factory layer, generation
/// 1 active, `LISA_HOME` prepared.
struct Home {
    _dir: tempfile::TempDir,
    store: GenerationStore,
    layout: ApplyLayout,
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
        Self {
            _dir: dir,
            store,
            layout,
        }
    }

    fn propose(&self, base: u64, operations: &[Value]) -> Proposal {
        let request: ChangeRequest = serde_json::from_value(json!({
            "base_generation": base,
            "title": "a change",
            "rationale": "asked for",
            "session": SessionId::new(),
            "operations": operations,
        }))
        .unwrap();
        propose(&self.store, &self.layout.view, &request, Submitter::Harness).unwrap()
    }

    /// T08-8's apply, the journal left for `settle`.
    fn apply(&self, operations: &[Value]) -> Applied {
        let proposal = self.propose(1, operations);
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
        journals(&self.layout.changes)
    }

    fn settle(&self, audit: &Arc<Audit>) -> Settle {
        Settle {
            store: self.store.clone(),
            layout: self.layout.clone(),
            packages: Arc::new(NoPackages),
            audit: Arc::clone(audit) as Arc<dyn ApprovalAudit>,
            apt_deferred: false,
        }
    }
}

fn journals(changes: &Path) -> usize {
    fs::read_dir(changes).map_or(0, |d| {
        d.filter(|e| e.as_ref().unwrap().path().join(JOURNAL).exists())
            .count()
    })
}

fn put(path: &str, content: &str) -> Value {
    json!({"op": "put", "domain": "andromeda", "path": path, "mode": "0644",
           "content_b64": b64(content.as_bytes())})
}

#[derive(Default)]
struct Audit(Mutex<Vec<AuditEntry>>);

impl ApprovalAudit for Audit {
    fn record(&self, event: AuditEntry) -> PortFuture<'_, Result<u64, String>> {
        let mut entries = self.0.lock().unwrap();
        entries.push(event);
        let seq = entries.len() as u64;
        Box::pin(async move { Ok(seq) })
    }
}

/// Records each call, with the journals there are when a generation's
/// ports are made; fails the checks named, for generation 2 only.
struct FakeParts {
    changes: PathBuf,
    fail: BTreeSet<String>,
    calls: Mutex<Vec<String>>,
}

impl FakeParts {
    fn new(changes: &Path, fail: &[&str]) -> Self {
        Self {
            changes: changes.to_owned(),
            fail: fail.iter().map(|s| (*s).to_owned()).collect(),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn call(&self, call: String) {
        self.calls.lock().unwrap().push(call);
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
    fn ok<T: Send + 'static>(&self, call: String, value: T) -> PortFuture<'_, Result<T, String>> {
        self.parts.call(call);
        Box::pin(async move { Ok(value) })
    }
}

impl Parts for FakeParts {
    fn ports(&self, generation: GenerationId) -> Box<dyn Ports + '_> {
        self.call(format!(
            "ports {generation} journals={}",
            journals(&self.changes)
        ));
        Box::new(FakePorts {
            parts: self,
            generation,
        })
    }

    fn settled(&self, generation: GenerationId) {
        self.call(format!("settled {generation}"));
    }
}

impl ReloadPorts for FakePorts<'_> {
    fn policy(&self) -> PortFuture<'_, Result<PolicyReloaded, String>> {
        self.ok("policy".into(), PolicyReloaded::default())
    }
    fn gateway(&self) -> PortFuture<'_, Result<GatewayReloaded, String>> {
        self.ok("gateway".into(), GatewayReloaded::default())
    }
    fn stop_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.ok(format!("stop:{name}"), ())
    }
    fn restart_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.ok(format!("restart:{name}"), ())
    }
    fn start_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.ok(format!("start:{name}"), ())
    }
    fn schedules(&self) -> PortFuture<'_, Result<(), String>> {
        self.ok("schedules".into(), ())
    }
    fn tools(&self) -> PortFuture<'_, Result<(), String>> {
        self.ok("tools".into(), ())
    }
    fn ui_panels(&self) -> PortFuture<'_, Result<(), String>> {
        self.ok("ui_panels".into(), ())
    }
    fn restart_channels(&self) -> PortFuture<'_, Result<(), String>> {
        self.ok("channels".into(), ())
    }
    fn restart_lisa(&self) -> PortFuture<'_, Result<(), String>> {
        self.ok("lisa".into(), ())
    }
}

impl CheckPorts for FakePorts<'_> {
    fn route_key_stored(&self) -> bool {
        false
    }
    fn run(&self, check: Check, _limit: Duration) -> PortFuture<'_, Result<(), String>> {
        let name = check.name();
        self.parts.call(format!("check {name}"));
        let fail = self.generation == g(2) && self.parts.fail.contains(&name);
        Box::pin(async move {
            if fail {
                Err(format!("{name}: not ready"))
            } else {
                Ok(())
            }
        })
    }
}

/// #282 review: steps 8 and 9 run with the journal still there, the
/// result goes into `meta.json`, and only then is the activation
/// acknowledged and the generation settled.
#[tokio::test]
async fn the_journal_stays_until_the_verification_is_recorded() {
    let home = Home::new();
    let applied = home.apply(&[put("services/web.toml", WEB)]);
    assert_eq!(applied.generation, g(2));
    assert_eq!(home.journals(), 1);
    let parts = FakeParts::new(&home.layout.changes, &[]);
    let audit = Arc::new(Audit::default());

    let settled = settle(&home.settle(&audit), &parts, &applied, Utc::now()).await;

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
    let meta = home.store.meta(g(2)).unwrap();
    let verify = meta.verify.unwrap();
    assert!(verify.ok);
    assert_eq!(verify.checks.len(), 1);
    assert_eq!(verify.checks[0].name, "service.ready:web");
    assert_eq!(home.store.pointers().unwrap().current, Some(g(2)));
    assert!(audit.0.lock().unwrap().is_empty());
}

/// A failed check rolls back to generation 1's content as generation 3
/// (T08-11, proposer `system`), audited `generation.rolled_back` with
/// the failures; generation 2 keeps its failed result, generation 3 is
/// reloaded and verified in turn; both journals go, each only after its
/// generation's result was recorded.
#[tokio::test]
async fn a_failed_verification_rolls_back_and_settles_that() {
    let home = Home::new();
    let applied = home.apply(&[put("services/web.toml", WEB)]);
    let parts = FakeParts::new(&home.layout.changes, &["service.ready:web"]);
    let audit = Arc::new(Audit::default());

    let settled = settle(&home.settle(&audit), &parts, &applied, Utc::now()).await;

    let Settled::RolledBack {
        failed,
        generation,
        again,
    } = settled
    else {
        panic!("{settled:?}");
    };
    assert_eq!(generation, g(3));
    assert!(!failed.result.ok);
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
    let pointers = home.store.pointers().unwrap();
    assert_eq!(pointers.current, Some(g(3)));
    let meta = home.store.meta(g(3)).unwrap();
    assert_eq!(meta.source, Source::Rollback { to: g(1) });
    assert_eq!(meta.proposer, "system");
    assert!(meta.verify.unwrap().ok);
    assert!(!home.store.meta(g(2)).unwrap().verify.unwrap().ok);

    let entries = audit.0.lock().unwrap();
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

// ---- the kernel's ports ----

const POLICY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../andromeda-policy/builtin");

/// A home whose `harness` view is a plain directory the test writes, with
/// the factory policy, and `[loop]` at its defaults.
struct Kernel {
    _dir: tempfile::TempDir,
    paths: Paths,
}

impl Kernel {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cfg = PathsConfig {
            home: Some(dir.path().join("home")),
            lib_dir: Some(dir.path().join("lib")),
            workspace: Some(dir.path().join("workspace")),
            runtime_dir: Some(dir.path().join("run")),
            ..PathsConfig::default()
        };
        let paths = Paths::resolve(&InstallLayout::LinuxFhs, &cfg).unwrap();
        fs::create_dir_all(paths.lib_dir().join("policy")).unwrap();
        fs::copy(
            Path::new(POLICY).join("builtin.toml"),
            paths.lib_dir().join("policy/builtin.toml"),
        )
        .unwrap();
        let view = paths.home().join("harness");
        fs::create_dir_all(view.join("policy")).unwrap();
        fs::create_dir_all(view.join("services")).unwrap();
        for entry in fs::read_dir(Path::new(POLICY).join("defaults")).unwrap() {
            let path = entry.unwrap().path();
            fs::copy(&path, view.join("policy").join(path.file_name().unwrap())).unwrap();
        }
        fs::write(view.join("harness.toml"), "schema = 1\n").unwrap();
        Self { _dir: dir, paths }
    }

    fn view(&self, relative: &str) -> PathBuf {
        self.paths.home().join("harness").join(relative)
    }

    fn rules(&self) -> Arc<RuleSet> {
        let text = fs::read_to_string(self.paths.lib_dir().join("policy/builtin.toml")).unwrap();
        let vars = PathVars {
            andromeda_home: self.paths.home().to_owned(),
            workspace: self.paths.workspace(),
            lisa_home: self.paths.lisa_home(),
            aliases: vec![],
        };
        Arc::new(
            RuleSet::compile(
                RuleSource {
                    name: "builtin.toml",
                    text: &text,
                },
                &[],
                &vars,
            )
            .unwrap(),
        )
    }

    fn context(&self) -> Arc<BootContext> {
        Arc::new(
            BootContext::new(
                self.rules(),
                g(1),
                Arc::new(AtomicBool::new(false)),
                vec![],
                Utc::now(),
            )
            .unwrap(),
        )
    }
}

/// The policy port compiles the new generation's rules with the built-in
/// ones and puts them, with the generation, into the kernel context;
/// `policy.load` passes. A changed `[loop]` restarts `lisa` (once). Rules
/// that do not compile leave the context as it was, and `policy.load`
/// fails.
#[tokio::test]
async fn the_policy_port_puts_the_new_rules_in_force() {
    let k = Kernel::new();
    let context = k.context();
    let before = context.snapshot();
    let parts = KernelParts::new(k.paths.clone(), Arc::clone(&context), None, None);

    let answers = parts.for_generation(g(2));
    let reloaded = answers.policy().await.unwrap();
    assert!(!reloaded.lisa_args_changed);
    let now = context.snapshot();
    assert_eq!(now.generation, g(2));
    assert!(!Arc::ptr_eq(&now.rules, &before.rules), "the new rules");
    answers
        .run(Check::PolicyLoad, Duration::from_secs(1))
        .await
        .unwrap();

    fs::write(
        k.view("harness.toml"),
        "schema = 1\n[loop]\nmax_iterations = 8\n",
    )
    .unwrap();
    let answers = parts.for_generation(g(3));
    assert!(answers.policy().await.unwrap().lisa_args_changed);
    let answers = parts.for_generation(g(4));
    assert!(!answers.policy().await.unwrap().lisa_args_changed, "once");

    fs::write(k.view("policy/99-bad.toml"), "schema = \"nope\"\n").unwrap();
    let in_force = context.snapshot();
    let answers = parts.for_generation(g(5));
    let err = answers.policy().await.unwrap_err();
    assert!(err.contains("does not compile"), "{err}");
    let after = context.snapshot();
    assert_eq!(after.generation, g(4));
    assert!(Arc::ptr_eq(&after.rules, &in_force.rules));
    assert!(
        answers
            .run(Check::PolicyLoad, Duration::from_secs(1))
            .await
            .is_err()
    );
    // No reload at all: `policy.load` cannot pass either.
    assert!(
        parts
            .for_generation(g(6))
            .run(Check::PolicyLoad, Duration::from_secs(1))
            .await
            .is_err()
    );
}

/// A posture's snapshot, read before a reload and written after it, does
/// not put the old rules or generation back.
#[tokio::test]
async fn a_posture_snapshot_keeps_the_reloaded_rules() {
    let k = Kernel::new();
    let context = k.context();
    let read_before = (*context.snapshot()).clone();
    let reloaded = k.rules();
    context.set_generation(g(2), Some(Arc::clone(&reloaded)));
    context.replace(read_before);
    let now = context.snapshot();
    assert_eq!(now.generation, g(2));
    assert!(Arc::ptr_eq(&now.rules, &reloaded));
}

/// The ports other tracks bring fail, each saying what it waits for, so
/// a change that needs one is rolled back rather than taken as verified;
/// not knowing whether the route's key is stored does not skip
/// `model.route`.
#[tokio::test]
async fn other_tracks_ports_fail_and_say_what_is_missing() {
    let k = Kernel::new();
    let parts = KernelParts::new(k.paths.clone(), k.context(), None, None);
    let answers = parts.for_generation(g(2));
    let not_wired = |r: Result<(), String>, what: &str| {
        let err = r.unwrap_err();
        assert!(err.starts_with("not wired: "), "{err}");
        assert!(err.ends_with(what), "{err}");
    };
    not_wired(answers.gateway().await.map(|_| ()), missing::GATEWAY);
    not_wired(answers.tools().await, missing::TOOLS);
    not_wired(answers.ui_panels().await, missing::UI_PANELS);
    not_wired(answers.restart_channels().await, missing::CHANNELS);
    let limit = Duration::from_secs(1);
    not_wired(
        answers.run(Check::ModelRoute, limit).await,
        missing::MODEL_ROUTE,
    );
    not_wired(
        answers.run(Check::ToolSelftest("t".into()), limit).await,
        missing::SELFTEST,
    );
    not_wired(
        answers.run(Check::PackagesPresent(vec![]), limit).await,
        missing::PACKAGES,
    );
    assert!(answers.route_key_stored());
    // Without step 13's supervisor and step 14's scheduler, nothing passes.
    assert!(answers.stop_service("web".into()).await.is_err());
    assert!(answers.start_service("web".into()).await.is_err());
    assert!(answers.restart_lisa().await.is_err());
    assert!(answers.schedules().await.is_err());
    assert!(answers.run(Check::LisaHealth, limit).await.is_err());
}

// ---- the services, through a supervisor ----

#[derive(Clone, Copy)]
enum Script {
    /// Starts and runs until signalled.
    Run,
    /// Starts and exits with this code.
    Exit(i32),
    /// The launcher fails.
    Fail,
}

/// The helper: a script per label (`Run` otherwise).
#[derive(Default)]
struct Helper {
    scripts: Mutex<BTreeMap<String, Script>>,
    spawns: Mutex<Vec<SpawnRequest>>,
    signals: Arc<Mutex<Vec<(String, Signal)>>>,
}

impl Helper {
    fn script(&self, label: &str, script: Script) {
        self.scripts.lock().unwrap().insert(label.into(), script);
    }

    fn programs(&self, label: &str) -> Vec<String> {
        self.spawns
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.label == label)
            .map(|s| s.program.clone())
            .collect()
    }

    fn signalled(&self, label: &str) -> bool {
        self.signals.lock().unwrap().iter().any(|(l, _)| l == label)
    }
}

impl Launch for Helper {
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ServiceProcess, String>> {
        let label = request.label.clone();
        let script = self
            .scripts
            .lock()
            .unwrap()
            .get(&label)
            .copied()
            .unwrap_or(Script::Run);
        self.spawns.lock().unwrap().push(request);
        let seen = Arc::clone(&self.signals);
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(16);
            let (signals, mut signal_rx) = mpsc::channel::<Signal>(4);
            tokio::spawn(async move {
                let exited = |code: Option<i32>, signal: Option<&str>| {
                    ServiceEvent::Exited(ExitInfo {
                        code,
                        signal: signal.map(str::to_owned),
                        oom_kill: false,
                    })
                };
                match script {
                    Script::Fail => {
                        let _ = tx
                            .send(ServiceEvent::Failed("exec: no such file".into()))
                            .await;
                    }
                    Script::Exit(code) => {
                        let _ = tx.send(ServiceEvent::Started { pid: Some(7) }).await;
                        let _ = tx.send(exited(Some(code), None)).await;
                    }
                    Script::Run => {
                        let _ = tx.send(ServiceEvent::Started { pid: Some(7) }).await;
                        if let Some(signal) = signal_rx.recv().await {
                            seen.lock().unwrap().push((label, signal));
                            let _ = tx.send(exited(None, Some(signal.as_str()))).await;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
            Ok(ServiceProcess {
                events: rx,
                signals,
            })
        })
    }
}

struct NoAudit;

impl ServiceAudit for NoAudit {
    fn record(&self, _: &'static str, _: &str, _: Value) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

fn manifest(name: &str, argv0: &str, extra: &str) -> String {
    format!(
        "schema = 1\nname = \"{name}\"\naccount = \"tool\"\nargv = [\"{argv0}\"]\n\
         cwd = \"/workspace\"\nprofile = \"desktop\"\n{extra}"
    )
}

fn parsed(name: &str, text: &str) -> ServiceManifest {
    ServiceManifest::parse(
        &format!("harness/services/{name}.toml"),
        text,
        ServiceSource::Generation,
    )
    .unwrap()
}

fn supervisor(
    services: Vec<ServiceManifest>,
    helper: &Arc<Helper>,
    logs: &Path,
) -> Arc<Supervisor> {
    let cfg = SupervisorConfig {
        backoff: vec![Duration::from_millis(10)],
        crash_window: Duration::from_secs(60),
        crash_max: 1,
        ready_reset: Duration::from_secs(60),
        kill_wait: Duration::from_secs(5),
        log_max_bytes: 1024,
        log_keep: 1,
        probe_roots: vec![PathBuf::from("/")],
        probe_forbidden: vec![],
    };
    Arc::new(
        Supervisor::start(
            services,
            "cli",
            &(Arc::clone(helper) as Arc<dyn Launch>),
            &(Arc::new(BasicRequests {
                path: "/usr/bin:/bin".into(),
                network: NetworkNeed::None,
                require: Requirements {
                    landlock: true,
                    seccomp: true,
                    cgroup: false,
                },
            }) as Arc<dyn ServiceRequests>),
            &(Arc::new(NoAudit) as Arc<dyn ServiceAudit>),
            &cfg,
            logs,
            None,
        )
        .unwrap(),
    )
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..500 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// T04 §4.6's table through the ports: a removed manifest's service is
/// stopped and forgotten, a changed one restarted with its new manifest, a
/// new one started; `service.ready` waits for each and passes for one the
/// profile does not run (#282 review); the ports refuse a generation
/// whose services do not form a valid set.
#[tokio::test]
async fn the_service_ports_follow_the_new_generation() {
    let k = Kernel::new();
    let helper = Arc::new(Helper::default());
    let old_web = parsed("web", &manifest("web", "/usr/bin/web-1", ""));
    let gone = parsed("gone", &manifest("gone", "/usr/bin/gone", ""));
    let logs = tempfile::tempdir().unwrap();
    let sup = supervisor(vec![old_web, gone], &helper, logs.path());
    let ready = |name: &str| {
        sup.status()
            .iter()
            .any(|s| s.name == name && s.state == ServiceState::Ready)
    };
    wait_for("both ready", || ready("web") && ready("gone")).await;

    // The new generation: web changed, gone removed, new and gui added.
    fs::write(
        k.view("services/web.toml"),
        manifest("web", "/usr/bin/web-2", ""),
    )
    .unwrap();
    fs::write(
        k.view("services/new.toml"),
        manifest("new", "/usr/bin/new", ""),
    )
    .unwrap();
    fs::write(
        k.view("services/gui.toml"),
        manifest("gui", "/usr/bin/gui", "profiles = [\"gui\"]\n"),
    )
    .unwrap();
    let parts = KernelParts::new(k.paths.clone(), k.context(), Some(Arc::clone(&sup)), None);
    let answers = parts.for_generation(g(2));
    let limit = Duration::from_secs(5);

    answers.stop_service("gone".into()).await.unwrap();
    assert!(helper.signalled("service:gone"), "stopped, not dropped");
    assert!(sup.status().iter().all(|s| s.name != "gone"));

    answers.restart_service("web".into()).await.unwrap();
    assert!(helper.signalled("service:web"), "the old run stopped first");
    answers
        .run(Check::ServiceReady("web".into()), limit)
        .await
        .unwrap();
    assert_eq!(
        helper.programs("service:web"),
        ["/usr/bin/web-1", "/usr/bin/web-2"]
    );

    answers.start_service("new".into()).await.unwrap();
    answers.start_service("gui".into()).await.unwrap();
    answers
        .run(Check::ServiceReady("new".into()), limit)
        .await
        .unwrap();
    // Not this profile's: passes, never spawned.
    answers
        .run(Check::ServiceReady("gui".into()), limit)
        .await
        .unwrap();
    assert_eq!(helper.programs("service:gui"), Vec::<String>::new());
    let names: Vec<String> = sup.status().into_iter().map(|s| s.name).collect();
    assert_eq!(names, ["new", "web"]);
    assert!(
        answers
            .run(Check::ServiceReady("nobody".into()), limit)
            .await
            .is_err()
    );

    // A cycle in the next generation: nothing is started.
    fs::write(
        k.view("services/a.toml"),
        manifest("a", "/usr/bin/a", "after = [\"b\"]\n"),
    )
    .unwrap();
    fs::write(
        k.view("services/b.toml"),
        manifest("b", "/usr/bin/b", "after = [\"a\"]\n"),
    )
    .unwrap();
    let answers = parts.for_generation(g(3));
    let err = answers.start_service("a".into()).await.unwrap_err();
    assert!(err.contains("the generation's services"), "{err}");
    assert_eq!(helper.programs("service:a"), Vec::<String>::new());
    sup.stop_all().await;
}

/// `service.ready` passes for a service that exits 0 before it is ready
/// (it does not apply here), and fails, saying why, for one that fails
/// after its manifest changed: the old run's "exited 0" is not read as
/// the new run's.
#[tokio::test]
async fn service_ready_reads_the_new_run() {
    let k = Kernel::new();
    let helper = Arc::new(Helper::default());
    helper.script("service:once", Script::Exit(0));
    let logs = tempfile::tempdir().unwrap();
    let once = parsed("once", &manifest("once", "/usr/bin/once", ""));
    let sup = supervisor(vec![once], &helper, logs.path());
    wait_for("exited 0", || {
        sup.status()
            .iter()
            .any(|s| s.state == ServiceState::Stopped && s.detail.as_deref() == Some("exited 0"))
    })
    .await;
    let parts = KernelParts::new(k.paths.clone(), k.context(), Some(Arc::clone(&sup)), None);
    let answers = parts.for_generation(g(2));
    let limit = Duration::from_secs(5);
    answers
        .run(Check::ServiceReady("once".into()), limit)
        .await
        .unwrap();

    // Its new manifest fails to start: the old "exited 0" must not pass.
    helper.script("service:once", Script::Fail);
    fs::write(
        k.view("services/once.toml"),
        manifest("once", "/usr/bin/once-2", ""),
    )
    .unwrap();
    answers.restart_service("once".into()).await.unwrap();
    let err = answers
        .run(Check::ServiceReady("once".into()), limit)
        .await
        .unwrap_err();
    assert!(err.contains("once failed"), "{err}");
    assert!(err.contains("no such file"), "{err}");
    sup.stop_all().await;
}
