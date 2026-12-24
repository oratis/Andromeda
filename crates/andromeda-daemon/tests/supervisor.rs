#![cfg(unix)]
//! T04-6: the supervisor's state machine (T04 §4.6) against a fake helper.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::NetworkNeed;
use andromeda_daemon::supervisor::{
    BasicRequests, ExitInfo, Installed, Launch, Membership, OnCritical, ServiceAudit, ServiceEvent,
    ServiceProcess, ServiceState, ServiceStatus, Supervisor, SupervisorConfig, file_present,
};
use andromeda_executor::proto::{OnDisconnect, Requirements, Signal, SpawnKind, SpawnRequest};
use andromeda_harness::{ServiceManifest, ServiceSource};
use serde_json::Value;
use tokio::sync::mpsc;

type BoxFut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// What one spawn of the fake helper does.
#[derive(Debug, Clone)]
enum Script {
    /// Starts, prints a line, exits with `code` after `after` (or when
    /// signalled, like `Run`).
    Exit { code: i32, after: Duration },
    /// Starts and runs until signalled; a stubborn one ignores all but KILL.
    Run { stubborn: bool },
    /// The launcher fails (an exec step).
    SpawnFails,
    /// The helper refuses the spawn with this error code.
    Refused(&'static str),
    /// The helper cannot be reached.
    Unavailable,
}

struct Fake {
    scripts: Mutex<VecDeque<Script>>,
    default: Mutex<Script>,
    spawns: Mutex<Vec<SpawnRequest>>,
    signals: Arc<Mutex<Vec<Signal>>>,
    /// Each running process's events, for [`Fake::kill_all`].
    live: Mutex<Vec<mpsc::Sender<ServiceEvent>>>,
}

impl Fake {
    fn new(default: Script) -> Arc<Self> {
        Arc::new(Self {
            scripts: Mutex::new(VecDeque::new()),
            default: Mutex::new(default),
            spawns: Mutex::new(vec![]),
            signals: Arc::new(Mutex::new(vec![])),
            live: Mutex::new(vec![]),
        })
    }

    /// The helper's `kill_all`: every running process ends with KILL,
    /// without the supervisor asking.
    async fn kill_all(&self) {
        let live: Vec<_> = std::mem::take(&mut *self.live.lock().unwrap());
        for tx in live {
            let _ = tx.send(exit_signal(Signal::Kill)).await;
        }
    }

    fn spawned(&self) -> Vec<SpawnRequest> {
        self.spawns.lock().unwrap().clone()
    }

    fn signals(&self) -> Vec<Signal> {
        self.signals.lock().unwrap().clone()
    }
}

fn exit_code(code: i32) -> ServiceEvent {
    ServiceEvent::Exited(ExitInfo {
        code: Some(code),
        signal: None,
        oom_kill: false,
    })
}

fn exit_signal(s: Signal) -> ServiceEvent {
    ServiceEvent::Exited(ExitInfo {
        code: None,
        signal: Some(s.as_str().to_owned()),
        oom_kill: false,
    })
}

impl Launch for Fake {
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ServiceProcess, String>> {
        self.spawns.lock().unwrap().push(request);
        let script = self
            .scripts
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| self.default.lock().unwrap().clone());
        let seen = Arc::clone(&self.signals);
        Box::pin(async move {
            if matches!(script, Script::Unavailable) {
                return Err("connection refused".into());
            }
            let (tx, rx) = mpsc::channel(16);
            let (signals, mut signal_rx) = mpsc::channel::<Signal>(4);
            if let Script::Refused(code) = script {
                let _ = tx
                    .send(ServiceEvent::Refused {
                        code: code.into(),
                        message: "refused".into(),
                    })
                    .await;
                return Ok(ServiceProcess {
                    events: rx,
                    signals,
                });
            }
            if matches!(script, Script::SpawnFails) {
                let _ = tx
                    .send(ServiceEvent::Failed("exec: program not found".into()))
                    .await;
                return Ok(ServiceProcess {
                    events: rx,
                    signals,
                });
            }
            self.live.lock().unwrap().push(tx.clone());
            tokio::spawn(async move {
                let _ = tx.send(ServiceEvent::Started { pid: Some(42) }).await;
                let _ = tx
                    .send(ServiceEvent::Output {
                        stderr: false,
                        bytes: b"hello\n".to_vec(),
                    })
                    .await;
                let (stubborn, deadline) = match script {
                    Script::Exit { code, after } => (false, Some((code, after))),
                    Script::Run { stubborn } => (stubborn, None),
                    _ => unreachable!(),
                };
                let sleep = tokio::time::sleep(deadline.map_or(Duration::from_secs(3600), |d| d.1));
                tokio::pin!(sleep);
                loop {
                    tokio::select! {
                        () = &mut sleep, if deadline.is_some() => {
                            let _ = tx.send(exit_code(deadline.map_or(0, |d| d.0))).await;
                            return;
                        }
                        signal = signal_rx.recv() => match signal {
                            Some(s) => {
                                seen.lock().unwrap().push(s);
                                if s == Signal::Kill || !stubborn {
                                    let _ = tx.send(exit_signal(s)).await;
                                    return;
                                }
                            }
                            None => return,
                        }
                    }
                }
            });
            Ok(ServiceProcess {
                events: rx,
                signals,
            })
        })
    }
}

#[derive(Default)]
struct Audit(Mutex<Vec<(String, Value)>>, std::sync::atomic::AtomicBool);

impl ServiceAudit for Audit {
    fn record(
        &self,
        kind: &'static str,
        _service: &str,
        data: Value,
    ) -> BoxFut<'_, Result<(), String>> {
        let failing = self.1.load(std::sync::atomic::Ordering::SeqCst);
        if !failing {
            self.0.lock().unwrap().push((kind.to_owned(), data));
        }
        Box::pin(async move {
            if failing {
                Err("disk full".into())
            } else {
                Ok(())
            }
        })
    }
}

impl Audit {
    fn kinds(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(k, _)| k.clone())
            .collect()
    }

    fn count(&self, kind: &str) -> usize {
        self.kinds().iter().filter(|k| *k == kind).count()
    }
}

fn service(name: &str, extra: &str) -> ServiceManifest {
    let text = format!(
        "schema = 1\nname = \"{name}\"\naccount = \"tool\"\nargv = [\"/usr/bin/svc\", \"--flag\"]\n\
         cwd = \"/workspace\"\nprofile = \"desktop\"\nenv = {{ MODE = \"test\" }}\n{extra}"
    );
    ServiceManifest::parse(
        &format!("harness/services/{name}.toml"),
        &text,
        ServiceSource::Generation,
    )
    .unwrap()
}

fn cfg() -> SupervisorConfig {
    SupervisorConfig {
        backoff: vec![Duration::from_millis(10), Duration::from_millis(20)],
        crash_window: Duration::from_secs(60),
        crash_max: 3,
        ready_reset: Duration::from_secs(60),
        stop_grace: Duration::from_secs(10),
        kill_wait: Duration::from_secs(5),
        log_max_bytes: 1024,
        log_keep: 2,
        // Tests that are not about the roots probe anywhere.
        probe_roots: vec![std::path::PathBuf::from("/")],
        probe_forbidden: vec![],
    }
}

fn requests() -> Arc<BasicRequests> {
    Arc::new(BasicRequests {
        path: "/usr/bin:/bin".into(),
        network: NetworkNeed::GatewayOnly,
        require: Requirements {
            landlock: true,
            seccomp: true,
            cgroup: true,
        },
    })
}

struct Run {
    sup: Supervisor,
    fake: Arc<Fake>,
    audit: Arc<Audit>,
    logs: tempfile::TempDir,
}

fn start(services: Vec<ServiceManifest>, fake: Arc<Fake>, cfg: &SupervisorConfig) -> Run {
    start_with(services, fake, cfg, Arc::new(Audit::default()), None)
}

/// [`start`] with this audit and safe mode's step 1.
fn start_with(
    services: Vec<ServiceManifest>,
    fake: Arc<Fake>,
    cfg: &SupervisorConfig,
    audit: Arc<Audit>,
    on_critical: Option<Arc<dyn OnCritical>>,
) -> Run {
    start_requests(services, fake, cfg, audit, on_critical, &(requests() as _))
}

/// [`start_with`] with these requests.
fn start_requests(
    services: Vec<ServiceManifest>,
    fake: Arc<Fake>,
    cfg: &SupervisorConfig,
    audit: Arc<Audit>,
    on_critical: Option<Arc<dyn OnCritical>>,
    requests: &Arc<dyn andromeda_daemon::supervisor::ServiceRequests>,
) -> Run {
    let logs = tempfile::tempdir().unwrap();
    let sup = Supervisor::start(
        services,
        "cli",
        &(Arc::clone(&fake) as Arc<dyn Launch>),
        requests,
        &(Arc::clone(&audit) as Arc<dyn ServiceAudit>),
        cfg,
        logs.path(),
        on_critical,
    )
    .unwrap();
    Run {
        sup,
        fake,
        audit,
        logs,
    }
}

fn state(r: &Run, name: &str) -> ServiceStatus {
    r.sup.status().into_iter().find(|s| s.name == name).unwrap()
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

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// A service is spawned as T06 §4.3.4 describes, becomes ready, logs its
/// output, and stops with its stop signal; every change is audited.
#[tokio::test]
async fn a_service_starts_logs_and_stops() {
    let r = start(
        vec![service("svc", "")],
        Fake::new(Script::Run { stubborn: false }),
        &cfg(),
    );
    wait_for("ready", || state(&r, "svc").state == ServiceState::Ready).await;
    let req = &r.fake.spawned()[0];
    assert_eq!(req.kind, SpawnKind::Service);
    assert_eq!(req.label, "service:svc");
    assert_eq!(req.on_disconnect, OnDisconnect::Kill);
    assert_eq!(req.program, "/usr/bin/svc");
    assert_eq!(req.args, ["--flag"]);
    assert_eq!(req.env["MODE"], "test");
    assert_eq!(req.env["PATH"], "/usr/bin:/bin");
    assert_eq!(req.profile.as_str(), "desktop");
    let s = state(&r, "svc");
    assert_eq!(s.pid, Some(42));
    assert!(s.ready_at.is_some());
    let log = r.logs.path().join("svc.log");
    wait_for("the log", || read(&log).contains("hello")).await;
    r.sup.stop_all().await;
    let s = state(&r, "svc");
    assert_eq!(s.state, ServiceState::Stopped);
    assert_eq!(s.last_exit.unwrap().signal.as_deref(), Some("TERM"));
    assert_eq!(r.fake.signals(), [Signal::Term]);
    assert_eq!(r.audit.kinds(), ["service.started", "service.exited"]);
    assert_eq!(r.audit.0.lock().unwrap()[1].1["next"], "stopped");
}

/// `stop_all` stops every service at once (#314 re-review): two that
/// ignore TERM are killed after one grace period, not one after the
/// other.
#[tokio::test]
async fn every_service_is_stopped_at_once() {
    let fake = Fake::new(Script::Run { stubborn: true });
    let grace = "[stop]\ngrace_seconds = 1\n";
    let r = start(
        vec![service("a", grace), service("b", grace)],
        Arc::clone(&fake),
        &cfg(),
    );
    wait_for("both started", || fake.spawned().len() == 2).await;
    let started = std::time::Instant::now();
    r.sup.stop_all().await;
    let took = started.elapsed();
    assert!(took >= Duration::from_secs(1), "{took:?}");
    assert!(
        took < Duration::from_millis(1800),
        "one grace, not two: {took:?}"
    );
}

/// `[supervisor] stop_grace_seconds` is what a built-in service gets, as
/// `lisa` is (its manifest is the kernel's own, not a file an operator
/// could change). A generation's service has its manifest's, as above.
#[tokio::test]
async fn a_built_in_service_gets_the_deployments_grace() {
    let fake = Fake::new(Script::Run { stubborn: true });
    let mut builtin = service("builtin", "[stop]\ngrace_seconds = 10\n");
    builtin.source = ServiceSource::Builtin;
    let deployment = andromeda_daemon::config::Supervisor {
        stop_grace_seconds: 1,
        ..Default::default()
    };
    let paths = andromeda_core::Paths::for_layout(&andromeda_core::InstallLayout::LinuxFhs);
    let from_file = SupervisorConfig::from_config(&deployment, &paths.unwrap());
    let cfg = SupervisorConfig {
        stop_grace: from_file.stop_grace,
        ..cfg()
    };
    let r = start(vec![builtin], Arc::clone(&fake), &cfg);
    wait_for("it started", || fake.spawned().len() == 1).await;
    let started = std::time::Instant::now();
    r.sup.stop_all().await;
    let took = started.elapsed();
    assert!(took >= Duration::from_secs(1), "{took:?}");
    assert!(took < Duration::from_secs(5), "not its own 10 s: {took:?}");
    assert_eq!(fake.signals(), [Signal::Term, Signal::Kill]);
}

/// The daemon's shutdown stops in reverse start order, one after the other
/// (T04 §4.6, #320 re-review): `b` comes after `a`, so `a` is asked to stop
/// only once `b` has, and `b` never loses `a` during its own grace.
#[tokio::test]
async fn the_shutdown_stops_in_reverse_start_order() {
    let fake = Fake::new(Script::Run { stubborn: true });
    let grace = "[stop]\ngrace_seconds = 1\n";
    let r = start(
        vec![
            service("a", grace),
            service("b", &format!("after = [\"a\"]\n{grace}")),
        ],
        Arc::clone(&fake),
        &cfg(),
    );
    wait_for("both ready", || {
        state(&r, "a").state == ServiceState::Ready && state(&r, "b").state == ServiceState::Ready
    })
    .await;
    let started = std::time::Instant::now();
    assert!(r.sup.shutdown(Duration::from_secs(30)).await);
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "one grace each, in turn"
    );
    let at = |name: &str| state(&r, name).last_exit.unwrap().at;
    assert!(at("b") < at("a"), "b first: {} {}", at("b"), at("a"));
}

/// The shutdown keeps to its limit (#320 re-review: the graces add up past
/// init's 30 s). Past it, the services not yet stopped are asked at once
/// and not waited for; they still stop.
#[tokio::test]
async fn the_shutdown_keeps_to_its_limit() {
    let fake = Fake::new(Script::Run { stubborn: true });
    let grace = "[stop]\ngrace_seconds = 2\n";
    let r = start(
        vec![service("a", grace), service("b", grace)],
        Arc::clone(&fake),
        &cfg(),
    );
    wait_for("both started", || fake.spawned().len() == 2).await;
    let started = std::time::Instant::now();
    assert!(!r.sup.shutdown(Duration::from_secs(1)).await);
    let took = started.elapsed();
    assert!(took < Duration::from_millis(1500), "{took:?}");
    wait_for("both stopped", || {
        state(&r, "a").state == ServiceState::Stopped
            && state(&r, "b").state == ServiceState::Stopped
    })
    .await;
}

/// [`BasicRequests`] with the kernel's stop flag.
struct Stoppable(Arc<BasicRequests>, Arc<std::sync::atomic::AtomicBool>);

impl andromeda_daemon::supervisor::ServiceRequests for Stoppable {
    fn request(
        &self,
        service: &ServiceManifest,
        spawn_id: andromeda_executor::proto::SpawnId,
    ) -> BoxFut<'_, Result<SpawnRequest, andromeda_daemon::supervisor::RequestError>> {
        self.0.request(service, spawn_id)
    }

    fn stopping(&self) -> bool {
        self.1.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The emergency stop's `kill_all{tool}` comes before it stops the
/// services, and ends the generation's tool services too (#320
/// re-review): while the stop is in force that exit is the stop's, not a
/// crash. A critical service one failure from its limit is parked
/// `stopped` for the resume, and safe mode is not entered. The same kill
/// with no stop in force is a crash that fails it.
#[tokio::test]
async fn a_kill_during_an_emergency_stop_is_not_a_crash() {
    use andromeda_daemon::safe_mode::{Entry, Generations, NoRollback, SafeMode};
    use andromeda_daemon::supervisor::{STOPPED_DETAIL, resumable};
    let fake = Fake::new(Script::Run { stubborn: false });
    // One crash first: the next counted failure reaches the limit.
    let crash = Script::Exit {
        code: 1,
        after: Duration::ZERO,
    };
    fake.scripts.lock().unwrap().push_back(crash.clone());
    let audit = Arc::new(Audit::default());
    let dir = tempfile::tempdir().unwrap();
    let safe = SafeMode::load(
        dir.path().join("safe-mode"),
        Arc::clone(&audit) as Arc<dyn ServiceAudit>,
    );
    let g = andromeda_core::GenerationId::new(1).unwrap();
    let entry = Entry::new(
        safe.clone(),
        Arc::new(move || Generations {
            current: g,
            good: Some(g),
            rolled_back_to: None,
        }),
        Arc::new(NoRollback),
    );
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cfg = SupervisorConfig {
        crash_max: 1,
        ..cfg()
    };
    let r = start_requests(
        vec![service("svc", "critical = true\n")],
        Arc::clone(&fake),
        &cfg,
        audit,
        Some(Arc::new(entry)),
        &(Arc::new(Stoppable(requests(), Arc::clone(&flag))) as _),
    );
    // The first spawn may look ready before its exit is seen: wait for the
    // second one.
    wait_for("ready after one crash", || {
        fake.spawned().len() == 2 && state(&r, "svc").state == ServiceState::Ready
    })
    .await;
    flag.store(true, std::sync::atomic::Ordering::SeqCst);
    fake.kill_all().await;
    wait_for("parked by the stop", || {
        state(&r, "svc").detail.as_deref() == Some(STOPPED_DETAIL)
    })
    .await;
    let s = state(&r, "svc");
    assert_eq!(s.state, ServiceState::Stopped);
    assert!(resumable(&s), "the resume starts it again");
    assert!(!safe.health().active);
    assert_eq!(
        r.audit.0.lock().unwrap().last().unwrap().1["next"],
        "stopped"
    );
    assert_eq!(fake.spawned().len(), 2, "not restarted while stopped");

    // The resume: the flag clears, then the service starts again.
    flag.store(false, std::sync::atomic::Ordering::SeqCst);
    r.sup.restart("svc").await;
    wait_for("ready again", || {
        state(&r, "svc").state == ServiceState::Ready
    })
    .await;
    // Control: with no stop in force, the same kill is a crash (and the
    // restart after it crashes too, if the operator's restart cleared the
    // window).
    fake.scripts.lock().unwrap().push_back(crash);
    fake.kill_all().await;
    wait_for("failed", || state(&r, "svc").state == ServiceState::Failed).await;
    assert!(!resumable(&state(&r, "svc")));
    wait_for("safe mode", || safe.health().active).await;
}

/// A `restart = "never"` service the stop's `kill_all` ends comes back with
/// the resume (#320 re-review): the stop's exit is checked before the
/// restart policy, so it is parked with the stop's detail, not as done.
#[tokio::test]
async fn a_never_service_ended_by_a_stop_is_resumed() {
    use andromeda_daemon::supervisor::{STOPPED_DETAIL, resumable};
    let fake = Fake::new(Script::Run { stubborn: false });
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let r = start_requests(
        vec![service("once", "restart = \"never\"\n")],
        Arc::clone(&fake),
        &cfg(),
        Arc::new(Audit::default()),
        None,
        &(Arc::new(Stoppable(requests(), Arc::clone(&flag))) as _),
    );
    wait_for("ready", || state(&r, "once").state == ServiceState::Ready).await;
    flag.store(true, std::sync::atomic::Ordering::SeqCst);
    fake.kill_all().await;
    wait_for("parked by the stop", || {
        state(&r, "once").detail.as_deref() == Some(STOPPED_DETAIL)
    })
    .await;
    assert!(resumable(&state(&r, "once")));
}

/// The first listener of `critical_failures` hears a failure that came
/// before it listened: its receiver was made before any service task ran
/// (#314 review: safe mode's `watch` subscribes after `start`).
#[tokio::test]
async fn the_first_critical_listener_misses_nothing() {
    let fake = Fake::new(Script::Exit {
        code: 1,
        after: Duration::ZERO,
    });
    let r = start(
        vec![service("svc", "critical = true\n")],
        Arc::clone(&fake),
        &cfg(),
    );
    wait_for("failed", || state(&r, "svc").state == ServiceState::Failed).await;
    let mut critical = r.sup.critical_failures();
    let failure = critical.try_recv().expect("the failure before listening");
    assert_eq!(failure.service, "svc");
}

/// A crashing service backs off; reaching the restart limit within the
/// window makes it `Failed`, and a critical one is reported for safe mode.
/// An operator restart starts it again with a fresh window.
#[tokio::test]
async fn a_crash_loop_fails_and_an_operator_restart_recovers() {
    let fake = Fake::new(Script::Exit {
        code: 1,
        after: Duration::ZERO,
    });
    let mut c = cfg();
    c.log_max_bytes = 8;
    let r = start(
        vec![service("svc", "critical = true\n")],
        Arc::clone(&fake),
        &c,
    );
    let mut critical = r.sup.critical_failures();
    wait_for("failed", || state(&r, "svc").state == ServiceState::Failed).await;
    // The first run and three restarts.
    assert_eq!(fake.spawned().len(), 4);
    assert_eq!(r.audit.count("service.restarted"), 3);
    // One start and one exit per run; the last exit says `failed`, once.
    assert_eq!(r.audit.count("service.started"), 4);
    assert_eq!(r.audit.count("service.exited"), 4);
    let nexts: Vec<String> = r
        .audit
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, _)| k == "service.exited")
        .map(|(_, d)| d["next"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(nexts, ["restart", "restart", "restart", "failed"]);
    let s = state(&r, "svc");
    assert_eq!(s.restarts_in_window, 3);
    assert!(s.detail.unwrap().contains("crash loop"));
    let failure = critical.recv().await.unwrap();
    assert_eq!(failure.service, "svc");
    assert_eq!(
        (failure.restarts, failure.window_seconds, failure.last_exit),
        (3, 60, Some((Some(1), None)))
    );
    // T04-12 (F07 §4.3 step 1): the failing exit says it enters safe mode;
    // the restarts before it do not.
    let flags: Vec<bool> = r
        .audit
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, _)| k == "service.exited")
        .map(|(_, d)| d["safe_mode"] == true)
        .collect();
    assert_eq!(flags, [false, false, false, true]);
    // The log rotated (8 bytes) and kept two old files, never three.
    let log = r.logs.path().join("svc.log");
    assert!(Path::new(&format!("{}.1", log.display())).exists());
    assert!(!Path::new(&format!("{}.3", log.display())).exists());

    *fake.default.lock().unwrap() = Script::Run { stubborn: false };
    assert_eq!(r.sup.restart("svc").await, Some(ServiceState::Starting));
    wait_for("ready again", || {
        state(&r, "svc").state == ServiceState::Ready
    })
    .await;
    // The operator restart cleared the window.
    assert_eq!(state(&r, "svc").restarts_in_window, 0);
    assert_eq!(r.sup.restart("ghost").await, None);
    r.sup.stop_all().await;
}

/// Exit 0 before readiness means "not applicable here": stopped, not
/// restarted, unless `restart = "always"`. `never` stops after any exit.
#[tokio::test]
async fn exit_zero_before_ready_stops_unless_always() {
    let not_yet = "[ready]\nkind = \"file\"\ntarget = \"/nonexistent/andromeda/ready\"\ntimeout_seconds = 5\n";
    let quick = Script::Exit {
        code: 0,
        after: Duration::from_millis(10),
    };
    let r = start(
        vec![service("a", not_yet)],
        Fake::new(quick.clone()),
        &cfg(),
    );
    wait_for("stopped", || {
        let s = state(&r, "a");
        s.state == ServiceState::Stopped && s.last_exit.is_some()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(r.fake.spawned().len(), 1);
    assert_eq!(state(&r, "a").detail.as_deref(), Some("exited 0"));

    let always = format!("restart = \"always\"\n{not_yet}");
    let r = start(vec![service("b", &always)], Fake::new(quick), &cfg());
    wait_for("restarted", || r.fake.spawned().len() >= 2).await;
    r.sup.stop_all().await;

    let r = start(
        vec![service("c", "restart = \"never\"\n")],
        Fake::new(Script::Exit {
            code: 3,
            after: Duration::from_millis(10),
        }),
        &cfg(),
    );
    wait_for("stopped", || {
        let s = state(&r, "c");
        s.state == ServiceState::Stopped && s.last_exit.is_some()
    })
    .await;
    assert_eq!(r.fake.spawned().len(), 1);
}

/// A service not ready within its timeout is stopped and retried; one that
/// ignores its stop signal is killed after its grace period; a refused
/// spawn counts as a failure.
#[tokio::test]
async fn not_ready_stubborn_and_refused_services() {
    let never_ready = "[ready]\nkind = \"file\"\ntarget = \"/nonexistent/andromeda/ready\"\ntimeout_seconds = 1\n[stop]\ngrace_seconds = 1\n";
    let fake = Fake::new(Script::Run { stubborn: true });
    let r = start(
        vec![service("slow", never_ready)],
        Arc::clone(&fake),
        &cfg(),
    );
    wait_for("a retry", || fake.spawned().len() >= 2).await;
    // Ignored TERM, then KILL after the 1-second grace.
    assert_eq!(&fake.signals()[..2], [Signal::Term, Signal::Kill]);
    let restarted = r.audit.0.lock().unwrap().iter().any(|(k, d)| {
        k == "service.restarted"
            && d["reason"]
                .as_str()
                .is_some_and(|s| s.contains("not ready"))
    });
    assert!(restarted);
    r.sup.stop_all().await;

    let fake = Fake::new(Script::SpawnFails);
    let r = start(vec![service("bad", "")], Arc::clone(&fake), &cfg());
    wait_for("failed", || state(&r, "bad").state == ServiceState::Failed).await;
    assert!(
        state(&r, "bad")
            .detail
            .unwrap()
            .contains("program not found")
    );
}

/// A service starts only once the services it comes after are ready, and
/// a service of another deployment profile is not supervised at all.
#[tokio::test]
async fn services_wait_for_their_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    // Canonical: file probes follow no link (macOS keeps it behind `/var`).
    let flag = dir.path().canonicalize().unwrap().join("display.ready");
    let display = service(
        "display",
        &format!(
            "[ready]\nkind = \"file\"\ntarget = \"{}\"\ntimeout_seconds = 30\n",
            flag.display()
        ),
    );
    let vnc = service("vnc", "after = [\"display\"]\n");
    let gui_only = service("panel", "profiles = [\"gui\"]\n");
    let r = start(
        vec![vnc, display, gui_only],
        Fake::new(Script::Run { stubborn: false }),
        &cfg(),
    );
    let names: Vec<String> = r.sup.status().into_iter().map(|s| s.name).collect();
    assert_eq!(names, ["display", "vnc"]);
    wait_for("display spawned", || r.fake.spawned().len() == 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(r.fake.spawned().len(), 1, "vnc must wait for display");
    std::fs::write(&flag, b"").unwrap();
    wait_for("vnc ready", || {
        state(&r, "vnc").state == ServiceState::Ready
    })
    .await;
    assert_eq!(r.fake.spawned()[1].label, "service:vnc");
    r.sup.stop_all().await;
    // Both stopped (all at once; the shutdown keeps the order).
    assert_eq!(state(&r, "vnc").state, ServiceState::Stopped);
    assert_eq!(state(&r, "display").state, ServiceState::Stopped);
}

/// The TCP probe: ready once the target accepts a connection.
#[tokio::test]
async fn a_tcp_probe_waits_for_the_port() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let r = start(
        vec![service(
            "web",
            &format!(
                "[ready]\nkind = \"tcp\"\ntarget = \"127.0.0.1:{port}\"\ntimeout_seconds = 5\n"
            ),
        )],
        Fake::new(Script::Run { stubborn: false }),
        &cfg(),
    );
    wait_for("ready", || state(&r, "web").state == ServiceState::Ready).await;
    drop(listener);
    r.sup.stop_all().await;
}

/// Item 45: a restart while a service is still `Starting` (started, its
/// readiness probe not yet passed) stops the old process and starts exactly
/// one new one, and the readiness probe applies to the new run.
#[tokio::test]
async fn a_restart_while_starting_runs_one_new_process_whose_readiness_counts() {
    // A port nothing listens on yet: the first run never becomes ready.
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let fake = Fake::new(Script::Run { stubborn: false });
    let r = start(
        vec![service(
            "web",
            &format!(
                "[ready]\nkind = \"tcp\"\ntarget = \"127.0.0.1:{port}\"\ntimeout_seconds = 30\n"
            ),
        )],
        Arc::clone(&fake),
        &cfg(),
    );
    wait_for("started", || state(&r, "web").pid.is_some()).await;
    assert_eq!(state(&r, "web").state, ServiceState::Starting);
    r.sup
        .restart_and_wait("web", andromeda_daemon::supervisor::RELOADED)
        .await
        .unwrap();
    wait_for("the second run", || {
        fake.spawned().len() == 2 && state(&r, "web").pid.is_some()
    })
    .await;
    assert_eq!(fake.signals(), [Signal::Term], "the old run was stopped");
    assert_eq!(state(&r, "web").state, ServiceState::Starting);
    // The new run's probe passes once the port listens.
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    wait_for("ready", || state(&r, "web").state == ServiceState::Ready).await;
    assert_eq!(fake.spawned().len(), 2, "exactly one new run");
    drop(listener);
    r.sup.stop_all().await;
}

/// Item 45: a restart while a service waits out its backoff starts it
/// again at once, exactly once.
#[tokio::test]
async fn a_restart_during_backoff_starts_one_run_at_once() {
    let fake = Fake::new(Script::Exit {
        code: 1,
        after: Duration::ZERO,
    });
    let mut c = cfg();
    c.backoff = vec![Duration::from_secs(3600)];
    let r = start(vec![service("svc", "")], Arc::clone(&fake), &c);
    wait_for("backoff", || {
        state(&r, "svc").state == ServiceState::Backoff
    })
    .await;
    assert_eq!(fake.spawned().len(), 1);
    *fake.default.lock().unwrap() = Script::Run { stubborn: false };
    r.sup
        .restart_and_wait("svc", andromeda_daemon::supervisor::RELOADED)
        .await
        .unwrap();
    wait_for("the new run", || {
        state(&r, "svc").state == ServiceState::Ready
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(fake.spawned().len(), 2, "one run, not one per waiting slot");
    r.sup.stop_all().await;
}

/// Review minor 1 (#197): a helper refusal keeps its code. `blocked` (an
/// emergency stop froze the account) parks the service without counting a
/// crash or reporting a critical failure; an unreachable helper is retried
/// without ever reaching `Failed`.
#[tokio::test]
async fn helper_refusals_are_not_crashes() {
    let fake = Fake::new(Script::Refused("blocked"));
    let r = start(
        vec![service("lisa_like", "critical = true\n")],
        Arc::clone(&fake),
        &cfg(),
    );
    let mut critical = r.sup.critical_failures();
    wait_for("blocked", || {
        state(&r, "lisa_like")
            .detail
            .is_some_and(|d| d.contains("emergency stop"))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(state(&r, "lisa_like").state, ServiceState::Stopped);
    assert_eq!(fake.spawned().len(), 1, "no retries while blocked");
    assert!(critical.try_recv().is_err());
    // Resumed by a restart once unblocked.
    *fake.default.lock().unwrap() = Script::Run { stubborn: false };
    r.sup.restart("lisa_like").await;
    wait_for("ready", || {
        state(&r, "lisa_like").state == ServiceState::Ready
    })
    .await;
    r.sup.stop_all().await;

    let fake = Fake::new(Script::Unavailable);
    let r = start(vec![service("svc", "")], Arc::clone(&fake), &cfg());
    wait_for("many attempts", || fake.spawned().len() >= 8).await;
    let s = state(&r, "svc");
    assert_ne!(s.state, ServiceState::Failed);
    assert!(s.detail.unwrap().contains("unavailable"));
    assert_eq!(r.audit.count("service.exited"), 0);
    r.sup.stop_all().await;
    assert_eq!(state(&r, "svc").state, ServiceState::Stopped);
}

/// Review minor 4 (#197): a service whose start cannot be audited is
/// stopped and not restarted (rather unavailable than unaudited).
#[tokio::test]
async fn a_start_that_cannot_be_audited_is_stopped() {
    let fake = Fake::new(Script::Run { stubborn: false });
    let logs = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    audit.1.store(true, std::sync::atomic::Ordering::SeqCst);
    let sup = Supervisor::start(
        vec![service("svc", "")],
        "cli",
        &(Arc::clone(&fake) as Arc<dyn Launch>),
        &(requests() as Arc<dyn andromeda_daemon::supervisor::ServiceRequests>),
        &(Arc::clone(&audit) as Arc<dyn ServiceAudit>),
        &cfg(),
        logs.path(),
        None,
    )
    .unwrap();
    let status = || sup.status().into_iter().next().unwrap();
    wait_for("failed", || status().state == ServiceState::Failed).await;
    assert!(status().detail.unwrap().contains("audit"));
    assert_eq!(fake.signals(), [Signal::Term]);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(fake.spawned().len(), 1);
}

/// Review minors 2 and blocker (#197): a dependency that exists only under
/// another deployment profile is not waited for; a file probe under a
/// kernel directory is refused and never spawned.
#[tokio::test]
async fn foreign_dependencies_and_kernel_probes() {
    let display = service("desktop_display", "profiles = [\"gui\"]\n");
    let panel = service("panel", "after = [\"desktop_display\"]\n");
    let kernel_dir = tempfile::tempdir().unwrap();
    let snoop = service(
        "snoop",
        &format!(
            "[ready]\nkind = \"file\"\ntarget = \"{}\"\ntimeout_seconds = 5\n",
            kernel_dir.path().join("keys/signing.key").display()
        ),
    );
    let mut c = cfg();
    c.probe_roots = vec![kernel_dir.path().parent().unwrap().to_owned()];
    c.probe_forbidden = vec![kernel_dir.path().to_owned()];
    let r = start(
        vec![display, panel, snoop],
        Fake::new(Script::Run { stubborn: false }),
        &c,
    );
    wait_for("panel ready", || {
        state(&r, "panel").state == ServiceState::Ready
    })
    .await;
    let s = state(&r, "snoop");
    assert_eq!(s.state, ServiceState::Failed);
    assert!(s.detail.unwrap().contains("kernel directory"));
    assert!(r.fake.spawned().iter().all(|q| q.label != "service:snoop"));
    assert_eq!(r.sup.status().len(), 2, "desktop_display is gui-only");
    r.sup.stop_all().await;
}

/// The HTTP and delay probes; a stop during backoff and a restart while
/// running (review: untested paths).
#[tokio::test]
async fn http_and_delay_probes_stop_in_backoff_and_restart_while_running() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.0 200 OK\r\n\r\n");
        }
    });
    let http = service(
        "web",
        &format!(
            "[ready]\nkind = \"http\"\ntarget = \"http://127.0.0.1:{port}/healthz\"\ntimeout_seconds = 5\n"
        ),
    );
    let delay = service("slow", "[ready]\nkind = \"delay\"\ntarget = \"1\"\n");
    let r = start(
        vec![http, delay],
        Fake::new(Script::Run { stubborn: false }),
        &cfg(),
    );
    wait_for("web ready", || {
        state(&r, "web").state == ServiceState::Ready
    })
    .await;
    wait_for("slow ready", || {
        state(&r, "slow").state == ServiceState::Ready
    })
    .await;
    // Restart while running: stopped, started again, audited as operator.
    r.sup.restart("web").await;
    wait_for("two spawns of web", || {
        r.fake
            .spawned()
            .iter()
            .filter(|q| q.label == "service:web")
            .count()
            == 2
    })
    .await;
    let operator = r
        .audit
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|(k, d)| k == "service.restarted" && d["reason"] == "operator");
    assert!(operator);
    r.sup.stop_all().await;

    // A stop while backing off.
    let mut c = cfg();
    c.backoff = vec![Duration::from_secs(30)];
    let r = start(
        vec![service("crashy", "")],
        Fake::new(Script::Exit {
            code: 1,
            after: Duration::ZERO,
        }),
        &c,
    );
    wait_for("backoff", || {
        state(&r, "crashy").state == ServiceState::Backoff
    })
    .await;
    r.sup.stop_all().await;
    assert_eq!(state(&r, "crashy").state, ServiceState::Stopped);
    assert_eq!(r.fake.spawned().len(), 1);
}

/// Review (#197): a file probe is resolved from `/` without following any
/// link, so a link on the way (or `/proc/self/root`) reads as absent, and
/// it must stay inside its allowed roots and outside the forbidden ones.
#[tokio::test]
async fn file_probes_follow_no_links_and_stay_in_their_roots() {
    let tmp = tempfile::tempdir().unwrap();
    // Canonical: on macOS the temporary directory sits behind `/var`, a link.
    let root = tmp.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("real")).unwrap();
    std::fs::write(root.join("real/ready"), b"").unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("dirlink")).unwrap();
    std::os::unix::fs::symlink(root.join("real/ready"), root.join("filelink")).unwrap();
    assert!(file_present(&root.join("real/ready")));
    // Each of these exists for `Path::exists`, which follows links.
    for bypass in [root.join("dirlink/ready"), root.join("filelink")] {
        assert!(bypass.exists());
        assert!(!file_present(&bypass), "{}", bypass.display());
    }
    #[cfg(target_os = "linux")]
    {
        let through_proc =
            Path::new("/proc/self/root").join(root.join("real/ready").strip_prefix("/").unwrap());
        assert!(through_proc.exists());
        assert!(!file_present(&through_proc));
    }
    assert!(!file_present(Path::new("relative/ready")));
    assert!(!file_present(&root.join("real/../real/ready")));
    assert!(!file_present(&root.join("missing")));

    // Through the supervisor: ready under the root; a link never is; a
    // target outside the roots or under a forbidden one is never started.
    let probe = |name: &str, target: &Path| {
        service(
            name,
            &format!(
                "[ready]\nkind = \"file\"\ntarget = \"{}\"\ntimeout_seconds = 30\n",
                target.display()
            ),
        )
    };
    let forbidden = root.join("kernel");
    std::fs::create_dir(&forbidden).unwrap();
    std::fs::write(forbidden.join("key"), b"").unwrap();
    let mut c = cfg();
    c.probe_roots = vec![root.clone()];
    c.probe_forbidden = vec![forbidden.clone()];
    let r = start(
        vec![
            probe("good", &root.join("real/ready")),
            probe("linked", &root.join("dirlink/ready")),
            probe("outside", Path::new("/etc/hostname")),
            probe("inside", &forbidden.join("key")),
        ],
        Fake::new(Script::Run { stubborn: false }),
        &c,
    );
    wait_for("good ready", || {
        state(&r, "good").state == ServiceState::Ready
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(state(&r, "linked").state, ServiceState::Starting);
    let outside = state(&r, "outside");
    assert_eq!(outside.state, ServiceState::Failed);
    assert!(
        outside
            .detail
            .unwrap()
            .contains("outside the allowed roots")
    );
    let inside = state(&r, "inside");
    assert_eq!(inside.state, ServiceState::Failed);
    assert!(inside.detail.unwrap().contains("kernel directory"));
    let spawned: Vec<String> = r.fake.spawned().iter().map(|q| q.label.clone()).collect();
    assert!(!spawned.contains(&"service:outside".to_owned()));
    assert!(!spawned.contains(&"service:inside".to_owned()));
    r.sup.stop_all().await;
}

/// Review (#197): the deny list is never empty by default. It covers
/// `/proc`, the state volume, `/etc/andromeda` and the workspace.
#[test]
fn the_default_probe_limits_cover_the_kernel_and_the_workspace() {
    let (deploy, paths) =
        andromeda_daemon::config::parse("schema = 1\n", &andromeda_core::InstallLayout::LinuxFhs)
            .unwrap();
    let c = SupervisorConfig::from_config(&deploy.supervisor, &paths);
    for root in [
        Path::new("/proc"),
        paths.home(),
        paths.config_dir(),
        &paths.workspace(),
    ] {
        assert!(
            c.probe_forbidden.iter().any(|f| f == root),
            "{}",
            root.display()
        );
    }
    assert!(
        c.probe_forbidden
            .iter()
            .any(|f| f == Path::new("/etc/andromeda"))
    );
    assert_eq!(
        c.probe_roots,
        [
            std::path::PathBuf::from("/run"),
            std::path::PathBuf::from("/tmp")
        ]
    );
}

/// Re-review minor (#197): `restarts_in_window` is counted against the
/// window when the status is read, so restarts older than the window stop
/// counting even while the service stays ready.
#[tokio::test]
async fn restarts_leave_the_count_as_the_window_slides() {
    let fake = Fake::new(Script::Run { stubborn: false });
    for _ in 0..2 {
        fake.scripts.lock().unwrap().push_back(Script::Exit {
            code: 1,
            after: Duration::from_millis(5),
        });
    }
    let mut c = cfg();
    c.crash_window = Duration::from_millis(400);
    let r = start(vec![service("svc", "")], Arc::clone(&fake), &c);
    wait_for("ready after two restarts", || {
        let s = state(&r, "svc");
        s.state == ServiceState::Ready && fake.spawned().len() == 3
    })
    .await;
    assert_eq!(state(&r, "svc").restarts_in_window, 2);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let s = state(&r, "svc");
    assert_eq!(s.state, ServiceState::Ready);
    assert_eq!(s.restarts_in_window, 0);
    r.sup.stop_all().await;
}

/// T04-12: the supervisor's critical failures put the kernel in safe mode
/// (`safe_mode::Entry`, given to `Supervisor::start`): a critical
/// service's crash loop writes the marker for it, and its failing exit
/// says `safe_mode`; a non-critical service's crash loop does neither.
#[tokio::test]
async fn a_critical_crash_loop_enters_safe_mode() {
    use andromeda_daemon::safe_mode::{Entry, Generations, NoRollback, OnDisk, SafeMode, load};
    let fake = Fake::new(Script::Exit {
        code: 1,
        after: Duration::ZERO,
    });
    let audit = Arc::new(Audit::default());
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("safe-mode");
    let safe = SafeMode::load(marker.clone(), Arc::clone(&audit) as Arc<dyn ServiceAudit>);
    let g = andromeda_core::GenerationId::new(1).unwrap();
    let entry = Entry::new(
        safe.clone(),
        Arc::new(move || Generations {
            current: g,
            good: Some(g),
            rolled_back_to: None,
        }),
        Arc::new(NoRollback),
    );
    let r = start_with(
        vec![service("svc", "critical = true\n"), service("plain", "")],
        Arc::clone(&fake),
        &cfg(),
        audit,
        Some(Arc::new(entry)),
    );
    wait_for("both failed", || {
        state(&r, "svc").state == ServiceState::Failed
            && state(&r, "plain").state == ServiceState::Failed
    })
    .await;
    let OnDisk::Present(m) = load(&marker) else {
        panic!("no marker")
    };
    assert_eq!((m.service.as_str(), m.restarts), ("svc", 3));
    assert!(safe.health().active);
    assert_eq!(r.audit.count("safe_mode.entered"), 1);
    let failing: Vec<bool> = r
        .audit
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, d)| k == "service.exited" && d["next"] == "failed")
        .map(|(_, d)| d["safe_mode"] == true)
        .collect();
    assert_eq!(failing.len(), 2, "one failing exit each");
    assert_eq!(
        failing.iter().filter(|f| **f).count(),
        1,
        "only the critical one"
    );
}

/// What the audit saw: for each failing `service.exited{safe_mode}`,
/// whether the marker held that service when it was recorded.
struct Watching {
    marker: std::path::PathBuf,
    seen: Mutex<Vec<(String, bool)>>,
}

impl ServiceAudit for Watching {
    fn record(
        &self,
        kind: &'static str,
        service: &str,
        data: Value,
    ) -> BoxFut<'_, Result<(), String>> {
        if kind == "service.exited" && data["safe_mode"] == true {
            let held = match andromeda_daemon::safe_mode::load(&self.marker) {
                andromeda_daemon::safe_mode::OnDisk::Present(m) => {
                    m.held().contains(&service.to_owned())
                }
                _ => false,
            };
            self.seen.lock().unwrap().push((service.to_owned(), held));
        }
        Box::pin(async { Ok(()) })
    }
}

/// #311 review minor 4: safe mode's step 1 runs in the failing service's
/// task before its `service.exited{safe_mode: true}` is recorded (F07
/// §4.3 step 1), so the marker holds the service when that record is
/// written; and no failure is lost, though nobody listens to
/// `critical_failures()` and more critical services fail than its channel
/// holds (16). Adversarial: calling the hook after the audit, or entering
/// from the channel, fails here.
#[tokio::test]
async fn the_marker_holds_a_service_before_its_failure_is_audited() {
    use andromeda_daemon::safe_mode::{Entry, Generations, NoRollback, OnDisk, SafeMode, load};
    let fake = Fake::new(Script::Exit {
        code: 1,
        after: Duration::ZERO,
    });
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("safe-mode");
    let audit = Arc::new(Watching {
        marker: marker.clone(),
        seen: Mutex::new(Vec::new()),
    });
    let safe = SafeMode::load(marker.clone(), Arc::clone(&audit) as Arc<dyn ServiceAudit>);
    let g = andromeda_core::GenerationId::new(1).unwrap();
    let entry = Entry::new(
        safe.clone(),
        Arc::new(move || Generations {
            current: g,
            good: Some(g),
            rolled_back_to: None,
        }),
        Arc::new(NoRollback),
    );
    let names: Vec<String> = (0..20).map(|i| format!("svc{i:02}")).collect();
    let logs = tempfile::tempdir().unwrap();
    let sup = Supervisor::start(
        names
            .iter()
            .map(|n| service(n, "critical = true\n"))
            .collect(),
        "cli",
        &(Arc::clone(&fake) as Arc<dyn Launch>),
        &(requests() as Arc<dyn andromeda_daemon::supervisor::ServiceRequests>),
        &(Arc::clone(&audit) as Arc<dyn ServiceAudit>),
        &cfg(),
        logs.path(),
        Some(Arc::new(entry)),
    )
    .unwrap();
    wait_for("all failed", || {
        sup.status().iter().all(|s| s.state == ServiceState::Failed)
    })
    .await;
    let mut seen = audit.seen.lock().unwrap().clone();
    seen.sort();
    assert_eq!(
        seen,
        names.iter().map(|n| (n.clone(), true)).collect::<Vec<_>>()
    );
    let OnDisk::Present(m) = load(&marker) else {
        panic!("no marker")
    };
    let mut held = m.held();
    held.sort();
    assert_eq!(held, names);
    assert!(safe.health().active);
}

fn spawns_of(r: &Run, name: &str) -> usize {
    let label = format!("service:{name}");
    r.fake.spawned().iter().filter(|q| q.label == label).count()
}

/// T04-11 (T04 §4.6's reload table) while the supervisor runs: a removed
/// service is stopped with its stop signal and forgotten; a changed one is
/// stopped and started with its new manifest and a fresh crash window,
/// audited `service.restarted{reason: "generation_activated"}`; a new one
/// starts; one of another profile is only known, and a running one that
/// moves to another profile is stopped.
#[tokio::test]
async fn a_reload_changes_the_services_while_running() {
    let r = start(
        vec![service("web", ""), service("old", "")],
        Fake::new(Script::Run { stubborn: false }),
        &cfg(),
    );
    wait_for("ready", || {
        state(&r, "web").state == ServiceState::Ready
            && state(&r, "old").state == ServiceState::Ready
    })
    .await;

    assert!(r.sup.remove("old").await.unwrap());
    assert_eq!(r.fake.signals(), [Signal::Term], "stopped as it says");
    assert!(r.sup.status().iter().all(|s| s.name != "old"));
    assert!(matches!(r.sup.membership("old"), Membership::Unknown));
    assert!(!r.sup.remove("old").await.unwrap(), "nothing left to stop");

    assert!(!state(&r, "web").critical);
    let web = service("web", "critical = true\n");
    let installed = r.sup.install(web.clone(), std::slice::from_ref(&web)).await;
    assert_eq!(installed, Ok(Installed::Restarted));
    assert_eq!(r.fake.signals(), [Signal::Term, Signal::Term]);
    wait_for("web again", || {
        spawns_of(&r, "web") == 2 && state(&r, "web").state == ServiceState::Ready
    })
    .await;
    assert!(state(&r, "web").critical, "the new manifest");
    let records = r.audit.0.lock().unwrap().clone();
    assert!(
        records
            .iter()
            .any(|(k, d)| k == "service.exited" && d["service"] == "web" && d["next"] == "restart")
    );
    assert!(records.iter().any(|(k, d)| k == "service.restarted"
        && d["service"] == "web"
        && d["reason"] == "generation_activated"));

    let fresh = service("fresh", "");
    assert_eq!(
        r.sup
            .install(fresh.clone(), &[web.clone(), fresh.clone()])
            .await,
        Ok(Installed::Started)
    );
    wait_for("fresh", || state(&r, "fresh").state == ServiceState::Ready).await;

    let gui = "profiles = [\"gui\"]\n";
    let panel = service("panel", gui);
    let set = [web.clone(), fresh, panel.clone()];
    assert_eq!(r.sup.install(panel, &set).await, Ok(Installed::NotHere));
    assert!(matches!(
        r.sup.membership("panel"),
        Membership::OtherProfile
    ));
    assert_eq!(spawns_of(&r, "panel"), 0);
    let moved = service("fresh", gui);
    let set = [web, service("panel", gui), moved.clone()];
    assert_eq!(r.sup.install(moved, &set).await, Ok(Installed::NotHere));
    assert!(matches!(
        r.sup.membership("fresh"),
        Membership::OtherProfile
    ));
    let names: Vec<String> = r.sup.status().into_iter().map(|s| s.name).collect();
    assert_eq!(names, ["web"]);
    r.sup.stop_all().await;
}

/// A service whose `after` names one the supervisor does not know yet
/// waits for it (a reload starts new services last), and starts once it
/// is added and ready; a cycle is refused; the built-in `lisa` is neither
/// installed nor removed by a reload.
#[tokio::test]
async fn a_service_waits_for_one_a_reload_adds_later() {
    let lisa = ServiceManifest::parse(
        "lib/services/lisa.toml",
        "schema = 1\nname = \"lisa\"\naccount = \"harness\"\nargv = [\"/usr/bin/lisa\"]\n\
         cwd = \"/workspace\"\n",
        ServiceSource::Builtin,
    )
    .unwrap();
    let r = start(
        vec![lisa.clone()],
        Fake::new(Script::Run { stubborn: false }),
        &cfg(),
    );
    wait_for("lisa", || state(&r, "lisa").state == ServiceState::Ready).await;
    let vnc = service("vnc", "after = [\"display\"]\n");
    let display = service("display", "");
    let set = [lisa.clone(), vnc.clone(), display.clone()];
    assert_eq!(r.sup.install(vnc, &set).await, Ok(Installed::Started));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(spawns_of(&r, "vnc"), 0, "vnc waits for display");
    let vnc = state(&r, "vnc");
    assert_eq!(vnc.state, ServiceState::Stopped);
    assert_eq!(vnc.detail.as_deref(), Some("waiting for display"));

    assert_eq!(r.sup.install(display, &set).await, Ok(Installed::Started));
    wait_for("vnc ready", || {
        state(&r, "vnc").state == ServiceState::Ready
    })
    .await;
    let labels: Vec<String> = r.fake.spawned().into_iter().map(|q| q.label).collect();
    assert_eq!(labels, ["service:lisa", "service:display", "service:vnc"]);

    let cyclic = service("display", "after = [\"vnc\"]\n");
    let set = [
        lisa.clone(),
        service("vnc", "after = [\"display\"]\n"),
        cyclic.clone(),
    ];
    let err = r.sup.install(cyclic, &set).await.unwrap_err();
    assert!(err.contains("cycle"), "{err}");
    let outside = service("other", "");
    assert!(
        r.sup.install(outside, &set).await.is_err(),
        "not in its set"
    );
    assert!(
        r.sup
            .install(lisa.clone(), std::slice::from_ref(&lisa))
            .await
            .is_err()
    );
    assert!(r.sup.remove("lisa").await.is_err());
    assert_eq!(state(&r, "lisa").state, ServiceState::Ready);
    r.sup.stop_all().await;
}

/// The new set is what is checked, not the others' old manifests (#340
/// review): two services swapping their `after` is no cycle, and each
/// restarts with its new manifest.
#[tokio::test]
async fn swapping_after_between_two_services_is_no_cycle() {
    let r = start(
        vec![service("a", ""), service("b", "after = [\"a\"]\n")],
        Fake::new(Script::Run { stubborn: false }),
        &cfg(),
    );
    wait_for("both", || {
        state(&r, "a").state == ServiceState::Ready && state(&r, "b").state == ServiceState::Ready
    })
    .await;
    let a = service("a", "after = [\"b\"]\n");
    let b = service("b", "");
    let set = [a.clone(), b.clone()];
    assert_eq!(r.sup.install(a, &set).await, Ok(Installed::Restarted));
    assert_eq!(r.sup.install(b, &set).await, Ok(Installed::Restarted));
    wait_for("both again", || {
        spawns_of(&r, "a") == 2
            && spawns_of(&r, "b") == 2
            && state(&r, "a").state == ServiceState::Ready
            && state(&r, "b").state == ServiceState::Ready
    })
    .await;
    let names: Vec<String> = r.sup.status().into_iter().map(|s| s.name).collect();
    assert_eq!(names, ["b", "a"], "in the new order");
    r.sup.stop_all().await;
}

/// A restart someone waits on (a reload restarting `lisa`) answers once
/// the run in progress has stopped; an unknown service is an error.
#[tokio::test]
async fn restart_and_wait_answers_after_the_old_run_stopped() {
    let r = start(
        vec![service("web", "")],
        Fake::new(Script::Run { stubborn: false }),
        &cfg(),
    );
    wait_for("ready", || state(&r, "web").state == ServiceState::Ready).await;
    r.sup
        .restart_and_wait("web", "generation_activated")
        .await
        .unwrap();
    assert_eq!(r.fake.signals(), [Signal::Term]);
    wait_for("again", || {
        spawns_of(&r, "web") == 2 && state(&r, "web").state == ServiceState::Ready
    })
    .await;
    assert!(r.sup.restart_and_wait("nobody", "x").await.is_err());
    r.sup.stop_all().await;
}

/// `service(name, "")` running `program` instead of `/usr/bin/svc`.
fn service_running(name: &str, program: &str) -> ServiceManifest {
    let text = format!(
        "schema = 1\nname = \"{name}\"\naccount = \"tool\"\nargv = [\"{program}\"]\n\
         cwd = \"/workspace\"\nprofile = \"desktop\"\n"
    );
    ServiceManifest::parse(
        &format!("harness/services/{name}.toml"),
        &text,
        ServiceSource::Generation,
    )
    .unwrap()
}

/// #340 follow-up (F07 §3.3): a service safe mode holds is started only by
/// an operator's restart. A reload that replaces it, or restarts it as it
/// restarts `lisa`, installs the new manifest and leaves it held; the
/// operator's restart then runs the new manifest.
#[tokio::test]
async fn a_reload_leaves_a_held_service_held() {
    use andromeda_daemon::supervisor::{HELD_DETAIL, Parked, RELOADED};
    let fake = Fake::new(Script::Run { stubborn: false });
    let logs = tempfile::tempdir().unwrap();
    let parked = std::collections::BTreeMap::from([("web".to_owned(), Parked::Held)]);
    let sup = Supervisor::start_parked(
        vec![service_running("web", "/usr/bin/web")],
        "cli",
        &(Arc::clone(&fake) as Arc<dyn Launch>),
        &(requests() as _),
        &(Arc::new(Audit::default()) as Arc<dyn ServiceAudit>),
        &cfg(),
        logs.path(),
        &parked,
        None,
    )
    .unwrap();
    let held = || {
        let s = sup.status().into_iter().find(|s| s.name == "web").unwrap();
        s.state == ServiceState::Failed && s.detail.as_deref() == Some(HELD_DETAIL)
    };
    wait_for("held", held).await;

    let new = service_running("web", "/usr/bin/web-2");
    let installed = sup.install(new.clone(), std::slice::from_ref(&new)).await;
    assert_eq!(installed, Ok(Installed::Parked));
    sup.restart_and_wait("web", RELOADED).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(fake.spawned().is_empty(), "not started by the reload");
    assert!(held(), "still held, with why");

    sup.restart("web").await;
    wait_for("the operator's restart", || fake.spawned().len() == 1).await;
    assert_eq!(
        fake.spawned()[0].program,
        "/usr/bin/web-2",
        "the new manifest"
    );
    sup.stop_all().await;
}

/// #340 follow-up (T04 §4.9): a service parked with the emergency stop's
/// detail (step 13 registers it so during a stop) keeps it through a
/// reload, which only installs the new manifest; the resume's restart
/// runs the new manifest.
#[tokio::test]
async fn a_reload_leaves_a_stop_parked_service_for_the_resume() {
    use andromeda_daemon::supervisor::{Parked, STOPPED_DETAIL};
    let fake = Fake::new(Script::Run { stubborn: false });
    let logs = tempfile::tempdir().unwrap();
    let parked = std::collections::BTreeMap::from([("web".to_owned(), Parked::Stopped)]);
    let sup = Supervisor::start_parked(
        vec![service_running("web", "/usr/bin/web")],
        "cli",
        &(Arc::clone(&fake) as Arc<dyn Launch>),
        &(requests() as _),
        &(Arc::new(Audit::default()) as Arc<dyn ServiceAudit>),
        &cfg(),
        logs.path(),
        &parked,
        None,
    )
    .unwrap();
    let parked_by_stop = || {
        let s = sup.status().into_iter().find(|s| s.name == "web").unwrap();
        s.state == ServiceState::Stopped && s.detail.as_deref() == Some(STOPPED_DETAIL)
    };
    wait_for("parked by the stop", parked_by_stop).await;
    let new = service_running("web", "/usr/bin/web-2");
    let installed = sup.install(new.clone(), std::slice::from_ref(&new)).await;
    assert_eq!(installed, Ok(Installed::Parked));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(fake.spawned().is_empty(), "not started by the reload");
    assert!(parked_by_stop());

    sup.restart_because("web", "resumed").await;
    wait_for("the resume", || fake.spawned().len() == 1).await;
    assert_eq!(
        fake.spawned()[0].program,
        "/usr/bin/web-2",
        "the new manifest"
    );
    sup.stop_all().await;
}
