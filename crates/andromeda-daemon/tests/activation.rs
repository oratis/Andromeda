#![cfg(unix)]
//! T04-11 part 2: the kernel's own ports for the reload after a generation
//! is activated: the policy engine (and the egress proxy that decides with
//! its rules), the supervisor's services, the checks, and the ports of
//! other tracks, which fail saying why. `settle` is `tests/settle.rs`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{GenerationId, InstallLayout, NetworkNeed, Paths, PathsConfig};
use andromeda_daemon::activation::{KernelParts, missing};
use andromeda_daemon::gateway::RulesEgress;
use andromeda_daemon::kernel::BootContext;
use andromeda_daemon::reload::{CheckPorts, ReloadPorts};
use andromeda_daemon::supervisor::{
    BasicRequests, BoxFut, ExitInfo, Launch, ServiceAudit, ServiceEvent, ServiceProcess,
    ServiceRequests, ServiceState, Supervisor, SupervisorConfig,
};
use andromeda_executor::egress::{CredentialKind, Decision, EgressGrant, EgressPolicy, Holder};
use andromeda_executor::proto::{Requirements, Signal, SpawnId, SpawnRequest};
use andromeda_harness::reload::Check;
use andromeda_harness::{ServiceManifest, ServiceSource};
use andromeda_policy::{PathVars, RuleSet, RuleSource};
use andromeda_runtime::sessions::KernelContext;
use chrono::Utc;
use serde_json::Value;
use tokio::sync::mpsc;

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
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

/// The egress proxy's policy decides with the rules in force in the
/// kernel context: a `deny_host` the policy port reloads refuses the next
/// connection to that host (#340 review).
#[tokio::test]
async fn the_egress_policy_decides_with_the_reloaded_rules() {
    let k = Kernel::new();
    let context = k.context();
    let egress = RulesEgress::new(Arc::clone(&context) as Arc<dyn KernelContext>);
    let holder = Holder {
        user: "exec-1".into(),
        kind: CredentialKind::Exec,
        spawn_id: SpawnId::new(),
        grant: EgressGrant::Hosts(vec!["blocked.test".into()]),
    };
    assert!(matches!(
        egress.decide(&holder, "blocked.test", 443),
        Decision::Allow { .. }
    ));
    fs::write(
        k.view("policy/90-deny.toml"),
        "schema = 1\n\n[[deny_host]]\nid = \"t04_11_deny\"\nhosts = [\"blocked.test\"]\n",
    )
    .unwrap();
    let parts = KernelParts::new(k.paths.clone(), Arc::clone(&context), None, None);
    parts.for_generation(g(2)).policy().await.unwrap();
    match egress.decide(&holder, "blocked.test", 443) {
        Decision::Deny { rule } => assert_eq!(rule, "t04_11_deny"),
        other @ Decision::Allow { .. } => panic!("{other:?}"),
    }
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
/// parts without a model gateway say so for `reload.gateway` and
/// `model.route`, and not knowing whether the route's key is stored does
/// not skip `model.route`. `reload.tools` passes: the restart of `lisa`
/// every tool change plans is its reload (T09 §4.6).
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
    assert_eq!(answers.tools().await, Ok(()));
    not_wired(answers.ui_panels().await, missing::UI_PANELS);
    not_wired(answers.restart_channels().await, missing::CHANNELS);
    let limit = Duration::from_secs(1);
    not_wired(
        answers.run(Check::ModelRoute, limit).await,
        missing::GATEWAY,
    );
    // No executor in these parts: the selftest cannot run, and says so.
    let selftest = answers
        .run(Check::ToolSelftest("t".into()), limit)
        .await
        .unwrap_err();
    assert!(selftest.contains("no executor"), "{selftest}");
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

/// `packages.present` with the kernel's package step: the query answers
/// for the activation's added packages, its error kept (#380 review: it
/// was never wired, so every real install would fail verification).
#[tokio::test]
async fn packages_present_asks_the_package_step() {
    use andromeda_core::PackageManager;
    use andromeda_daemon::activation::PresentProbe;
    use andromeda_daemon::reload::PortFuture;
    use andromeda_harness::PackageEntry;
    struct Probe(Mutex<Vec<String>>);
    impl PresentProbe for Probe {
        fn present<'a>(
            &'a self,
            added: &'a [(PackageManager, PackageEntry)],
        ) -> PortFuture<'a, Result<(), String>> {
            let names: Vec<String> = added.iter().map(|(_, e)| e.name.clone()).collect();
            self.0.lock().unwrap().extend(names.clone());
            Box::pin(async move {
                if names.iter().any(|n| n == "gone") {
                    Err("not installed: npm:gone (Absent)".into())
                } else {
                    Ok(())
                }
            })
        }
    }
    let k = Kernel::new();
    let probe = Arc::new(Probe(Mutex::new(Vec::new())));
    let parts = KernelParts::new(k.paths.clone(), k.context(), None, None)
        .with_present(Arc::clone(&probe) as Arc<dyn PresentProbe>);
    let answers = parts.for_generation(g(2));
    let entry = |name: &str| {
        let entry: PackageEntry =
            toml::from_str(&format!("name = \"{name}\"\nversion = \"1.0.0\"\n")).unwrap();
        (PackageManager::Npm, entry)
    };
    let limit = Duration::from_secs(1);
    answers
        .run(Check::PackagesPresent(vec![entry("here")]), limit)
        .await
        .unwrap();
    let err = answers
        .run(Check::PackagesPresent(vec![entry("gone")]), limit)
        .await
        .unwrap_err();
    assert!(err.contains("npm:gone"), "{err}");
    assert_eq!(*probe.0.lock().unwrap(), ["here", "gone"]);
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
    supervisor_parked(services, helper, logs, &std::collections::BTreeMap::new())
}

/// [`supervisor`], with what step 13 would register parked.
fn supervisor_parked(
    services: Vec<ServiceManifest>,
    helper: &Arc<Helper>,
    logs: &Path,
    parked: &std::collections::BTreeMap<String, andromeda_daemon::supervisor::Parked>,
) -> Arc<Supervisor> {
    let cfg = SupervisorConfig {
        backoff: vec![Duration::from_millis(10)],
        crash_window: Duration::from_secs(60),
        crash_max: 1,
        ready_reset: Duration::from_secs(60),
        stop_grace: Duration::from_secs(10),
        kill_wait: Duration::from_secs(5),
        log_max_bytes: 1024,
        log_keep: 1,
        probe_roots: vec![PathBuf::from("/")],
        probe_forbidden: vec![],
    };
    Arc::new(
        Supervisor::start_parked(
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
            parked,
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

/// #340 review: a removal is checked with the new set too. A generation
/// whose services would leave one waiting for the removed one forever is
/// refused before anything is stopped.
#[tokio::test]
async fn a_removal_is_checked_with_the_new_set() {
    let k = Kernel::new();
    let helper = Arc::new(Helper::default());
    let logs = tempfile::tempdir().unwrap();
    let base = parsed("base", &manifest("base", "/usr/bin/base", ""));
    let top = parsed(
        "top",
        &manifest("top", "/usr/bin/top", "after = [\"base\"]\n"),
    );
    let sup = supervisor(vec![base, top], &helper, logs.path());
    let ready = |name: &str| {
        sup.status()
            .iter()
            .any(|s| s.name == name && s.state == ServiceState::Ready)
    };
    wait_for("both ready", || ready("base") && ready("top")).await;
    // The new generation drops `base` but keeps `top` after it.
    fs::write(
        k.view("services/top.toml"),
        manifest("top", "/usr/bin/top", "after = [\"base\"]\n"),
    )
    .unwrap();
    let parts = KernelParts::new(k.paths.clone(), k.context(), Some(Arc::clone(&sup)), None);
    let answers = parts.for_generation(g(2));
    let err = answers.stop_service("base".into()).await.unwrap_err();
    assert!(err.contains("the generation's services"), "{err}");
    assert!(!helper.signalled("service:base"), "nothing stopped");
    assert!(ready("base"));
    sup.stop_all().await;
}

/// #340 review: the ports check a service against the new set, not the
/// others' old manifests: two services swapping their `after` restart.
#[tokio::test]
async fn the_ports_check_the_new_set_not_the_old_manifests() {
    let k = Kernel::new();
    let helper = Arc::new(Helper::default());
    let logs = tempfile::tempdir().unwrap();
    let a = parsed("a", &manifest("a", "/usr/bin/a", ""));
    let b = parsed("b", &manifest("b", "/usr/bin/b", "after = [\"a\"]\n"));
    let sup = supervisor(vec![a, b], &helper, logs.path());
    let ready = |name: &str| {
        sup.status()
            .iter()
            .any(|s| s.name == name && s.state == ServiceState::Ready)
    };
    wait_for("both ready", || ready("a") && ready("b")).await;
    fs::write(
        k.view("services/a.toml"),
        manifest("a", "/usr/bin/a-2", "after = [\"b\"]\n"),
    )
    .unwrap();
    fs::write(k.view("services/b.toml"), manifest("b", "/usr/bin/b-2", "")).unwrap();
    let parts = KernelParts::new(k.paths.clone(), k.context(), Some(Arc::clone(&sup)), None);
    let answers = parts.for_generation(g(2));
    answers.restart_service("a".into()).await.unwrap();
    answers.restart_service("b".into()).await.unwrap();
    let limit = Duration::from_secs(5);
    answers
        .run(Check::ServiceReady("a".into()), limit)
        .await
        .unwrap();
    answers
        .run(Check::ServiceReady("b".into()), limit)
        .await
        .unwrap();
    assert_eq!(helper.programs("service:a"), ["/usr/bin/a", "/usr/bin/a-2"]);
    assert_eq!(helper.programs("service:b"), ["/usr/bin/b", "/usr/bin/b-2"]);
    sup.stop_all().await;
}

/// #340 follow-up: a service the reload kept parked (held by safe mode
/// here) has no run to verify: `service.ready` passes, and `lisa.health`
/// for a held `lisa`, so the change is not rolled back for it. Its next
/// start (an operator's restart) runs the new manifest.
#[tokio::test]
async fn a_service_the_reload_keeps_parked_passes_service_ready() {
    use andromeda_daemon::supervisor::Parked;
    let k = Kernel::new();
    let helper = Arc::new(Helper::default());
    let logs = tempfile::tempdir().unwrap();
    let held = parsed("held", &manifest("held", "/usr/bin/held", ""));
    let lisa = ServiceManifest::parse(
        "lisa.toml",
        "schema = 1\nname = \"lisa\"\naccount = \"harness\"\nargv = [\"/usr/bin/lisa\"]\n\
         cwd = \"/workspace\"\nprofile = \"desktop\"\n",
        ServiceSource::Builtin,
    )
    .unwrap();
    let parked = std::collections::BTreeMap::from([
        ("held".to_owned(), Parked::Held),
        ("lisa".to_owned(), Parked::Held),
    ]);
    let sup = supervisor_parked(vec![held, lisa], &helper, logs.path(), &parked);
    wait_for("held", || {
        sup.status()
            .iter()
            .filter(|s| s.state == ServiceState::Failed)
            .count()
            == 2
    })
    .await;
    let parts = KernelParts::new(k.paths.clone(), k.context(), Some(Arc::clone(&sup)), None);
    let checks = parts.for_generation(g(2));
    checks
        .run(Check::ServiceReady("held".into()), Duration::from_secs(5))
        .await
        .unwrap();
    checks
        .run(Check::LisaHealth, Duration::from_secs(5))
        .await
        .unwrap();
    // Passed, but recorded as not run (#340 re-review): never read as a
    // run of their own.
    let parked = "not run (parked)".to_owned();
    assert_eq!(
        andromeda_daemon::reload::CheckPorts::not_run(&checks),
        vec![
            (Check::ServiceReady("held".into()).name(), parked.clone()),
            (Check::LisaHealth.name(), parked),
        ]
    );

    sup.stop_all().await;
}

/// A `lisa` kept parked passes `lisa.health` without running: the
/// verification passes, but `lisa_healthy` is false, so a fallback that
/// asks it never counts a parked LISA as healthy (ADR 0007, #340
/// re-review).
#[test]
fn a_parked_lisa_is_never_counted_healthy() {
    use andromeda_harness::store::{VerifyCheck, VerifyResult};
    let passed = |not_run: Vec<(String, String)>| andromeda_daemon::reload::Verification {
        result: VerifyResult {
            ok: true,
            checks: vec![VerifyCheck {
                name: Check::LisaHealth.name(),
                ok: true,
                ms: 0,
                skipped: None,
            }],
        },
        failures: Vec::new(),
        lisa_restarted: false,
        not_run,
    };
    assert!(passed(Vec::new()).lisa_healthy());
    let parked = passed(vec![(Check::LisaHealth.name(), "not run (parked)".into())]);
    assert!(parked.result.ok, "the change is not rolled back for it");
    assert!(!parked.lisa_healthy());
}
