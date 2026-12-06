#![cfg(unix)]
//! T04-6: the supervisor's state machine (T04 §4.6) against a fake helper.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::NetworkNeed;
use andromeda_daemon::supervisor::{
    BasicRequests, ExitInfo, Launch, ServiceAudit, ServiceEvent, ServiceProcess, ServiceState,
    ServiceStatus, Supervisor, SupervisorConfig,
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
    /// The helper refuses the spawn.
    SpawnFails,
}

struct Fake {
    scripts: Mutex<VecDeque<Script>>,
    default: Mutex<Script>,
    spawns: Mutex<Vec<SpawnRequest>>,
    signals: Arc<Mutex<Vec<Signal>>>,
}

impl Fake {
    fn new(default: Script) -> Arc<Self> {
        Arc::new(Self {
            scripts: Mutex::new(VecDeque::new()),
            default: Mutex::new(default),
            spawns: Mutex::new(vec![]),
            signals: Arc::new(Mutex::new(vec![])),
        })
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
            if matches!(script, Script::SpawnFails) {
                return Err("program not found".into());
            }
            let (tx, rx) = mpsc::channel(16);
            let (signals, mut signal_rx) = mpsc::channel::<Signal>(4);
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
                    Script::SpawnFails => unreachable!(),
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
struct Audit(Mutex<Vec<(String, Value)>>);

impl ServiceAudit for Audit {
    fn record(&self, kind: &'static str, _service: &str, data: Value) -> BoxFut<'_, ()> {
        self.0.lock().unwrap().push((kind.to_owned(), data));
        Box::pin(async {})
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
        kill_wait: Duration::from_secs(5),
        log_max_bytes: 1024,
        log_keep: 2,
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
    let logs = tempfile::tempdir().unwrap();
    let audit = Arc::new(Audit::default());
    let sup = Supervisor::start(
        services,
        "cli",
        &(Arc::clone(&fake) as Arc<dyn Launch>),
        &(requests() as Arc<dyn andromeda_daemon::supervisor::ServiceRequests>),
        &(Arc::clone(&audit) as Arc<dyn ServiceAudit>),
        cfg,
        logs.path(),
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
    let s = state(&r, "svc");
    assert_eq!(s.restarts_in_window, 3);
    assert!(s.detail.unwrap().contains("crash loop"));
    assert_eq!(critical.recv().await.unwrap(), "svc");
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
    let flag = dir.path().join("display.ready");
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
    // Stopped in reverse order.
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
