#![cfg(unix)]
//! T04-9: loading the generation's schedules (part 1) and running them
//! (part 2, startup step 14; T04 §4.7, T11 §4.3).

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{InstallLayout, NetworkNeed, Paths, PathsConfig, Principal, SessionId};
use andromeda_core::{SessionOrigin, TaintKind};
use andromeda_daemon::boot::Booted;
use andromeda_daemon::gateway::{RunEnv, RunEnvSource};
use andromeda_daemon::scheduler::{
    Clock, LastRun, Loaded, Outcome, Runner, Scheduler, State, SystemClock, jitter, load,
    load_state, save_state, state_path, wall_seconds,
};
use andromeda_daemon::supervisor::{
    BasicRequests, BoxFut, ExitInfo, Launch, ServiceEvent, ServiceProcess,
};
use andromeda_executor::proto::{Account, Requirements, Signal, SpawnKind, SpawnRequest};
use andromeda_harness::ScheduleManifest;
use andromeda_runtime::sessions::{FullView, SessionView};
use chrono::{DateTime, Utc};
use support::Fixture;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

fn paths(home: &std::path::Path) -> Paths {
    let cfg = PathsConfig {
        home: Some(home.to_owned()),
        ..PathsConfig::default()
    };
    Paths::resolve(&InstallLayout::LinuxFhs, &cfg).unwrap()
}

/// Only a missing directory means no schedules (#316 review). One that
/// cannot be read (not a directory, no permission) or a `.toml` whose name
/// is not UTF-8 is a refusal, logged and kept, never silently nothing.
#[test]
fn what_cannot_be_read_is_refused_not_skipped() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().unwrap();
    let p = paths(home.path());
    let dir = p.harness_view().join("schedules");
    fs::create_dir_all(dir.parent().unwrap()).unwrap();
    let refused_dir = |loaded: andromeda_daemon::scheduler::Loaded, what: &str| {
        assert!(loaded.schedules.is_empty(), "{what}");
        assert_eq!(loaded.refused.len(), 1, "{what}: {:?}", loaded.refused);
        let (file, why) = &loaded.refused[0];
        assert_eq!(file, "harness/schedules", "{what}");
        assert!(why.contains("cannot read the directory"), "{what}: {why}");
    };

    // ENOTDIR: a file where the directory should be.
    fs::write(&dir, "not a directory").unwrap();
    refused_dir(load(&p), "a file");
    fs::remove_file(&dir).unwrap();

    // EACCES: a directory with mode 0000 (root reads it anyway).
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("beat.toml"),
        "schema = 1\nname = \"beat\"\nevery = \"1h\"\n[action]\nkind = \"lisa_heartbeat\"\n",
    )
    .unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&dir).is_err() {
        refused_dir(load(&p), "mode 0000");
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(load(&p).schedules.len(), 1);

    // A `.toml` whose name is not UTF-8, where the file system allows one
    // (Linux; APFS refuses to create it).
    let bad = std::ffi::OsStr::from_bytes(b"\xffbeat.toml");
    if fs::write(dir.join(bad), "").is_ok() {
        let loaded = load(&p);
        assert_eq!(loaded.schedules.len(), 1);
        assert_eq!(loaded.refused.len(), 1, "{:?}", loaded.refused);
        let (file, why) = &loaded.refused[0];
        assert!(file.starts_with("harness/schedules/"), "{file}");
        assert!(why.contains("not UTF-8"), "{why}");
    }
}

/// Good manifests load; one refused by the manifest rules (an `origin`) or
/// by T11-12's checks (an empty prompt, a task starting with `-`) is
/// refused with its file, once, when loaded; other files are ignored.
#[test]
fn schedules_are_checked_when_loaded() {
    let home = tempfile::tempdir().unwrap();
    let p = paths(home.path());
    assert_eq!(
        load(&p),
        andromeda_daemon::scheduler::Loaded::default(),
        "none"
    );
    let dir = p.harness_view().join("schedules");
    fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, body: &str| {
        fs::write(
            dir.join(format!("{name}.toml")),
            format!("schema = 1\nname = \"{name}\"\nevery = \"1h\"\n{body}"),
        )
        .unwrap();
    };
    write("beat", "[action]\nkind = \"lisa_heartbeat\"\n");
    write(
        "ask",
        "[action]\nkind = \"lisa_prompt\"\nprompt = \"Check the inbox\"\n",
    );
    write(
        "empty",
        "[action]\nkind = \"lisa_prompt\"\nprompt = \"  \"\n",
    );
    write(
        "dash",
        "[action]\nkind = \"lisa_heartbeat\"\ntask = \"-rf\"\n",
    );
    write(
        "origin",
        "origin = \"task\"\n[action]\nkind = \"lisa_heartbeat\"\n",
    );
    fs::write(dir.join("README.md"), "not a schedule").unwrap();
    let loaded = load(&p);
    let names: Vec<&str> = loaded.schedules.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["ask", "beat"]);
    let refused: Vec<&str> = loaded.refused.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(
        refused,
        [
            "harness/schedules/dash.toml",
            "harness/schedules/empty.toml",
            "harness/schedules/origin.toml",
        ]
    );
    assert!(
        loaded.refused[0].1.contains("task name"),
        "{:?}",
        loaded.refused
    );
    assert!(
        loaded.refused[1].1.contains("prompt"),
        "{:?}",
        loaded.refused
    );
}

// ---- Part 2: running them ----

fn t(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

/// A manifest `name` running `lisa heartbeat run tidy` every minute;
/// `top` goes before `[action]`, `tail` after it.
fn manifest(name: &str, top: &str, tail: &str) -> ScheduleManifest {
    let text = format!(
        "schema = 1\nname = \"{name}\"\nevery = \"1m\"\n{top}\n\
         [action]\nkind = \"lisa_heartbeat\"\ntask = \"tidy\"\n{tail}\n"
    );
    ScheduleManifest::parse(&format!("harness/schedules/{name}.toml"), &text).unwrap()
}

/// One token issued: its session, budget, ttl and id.
type Issued = (SessionId, Option<andromeda_core::Budget>, Duration, Uuid);

/// Steps 10–11's run tokens, recorded; `refuse` refuses every one.
#[derive(Default)]
struct Runs {
    refuse: Option<String>,
    issued: Mutex<Vec<Issued>>,
    ended: Mutex<Vec<Uuid>>,
}

impl Runs {
    fn tokens(&self) -> Vec<Uuid> {
        self.issued.lock().unwrap().iter().map(|i| i.3).collect()
    }

    fn ended(&self) -> Vec<Uuid> {
        self.ended.lock().unwrap().clone()
    }
}

impl RunEnvSource for Runs {
    fn for_run(
        &self,
        session: SessionId,
        budget: Option<andromeda_core::Budget>,
        ttl: Duration,
    ) -> BoxFut<'_, Result<RunEnv, String>> {
        if let Some(e) = &self.refuse {
            let refused = Err(e.clone());
            return Box::pin(async move { refused });
        }
        let token = Uuid::new_v4();
        self.issued
            .lock()
            .unwrap()
            .push((session, budget, ttl, token));
        let env = RunEnv {
            set: vec![("ANTHROPIC_API_KEY".into(), format!("run-{token}"))],
            unset: vec![],
            token,
        };
        Box::pin(async move { Ok(env) })
    }

    fn end_run(&self, token: Uuid) -> BoxFut<'_, Result<(), String>> {
        self.ended.lock().unwrap().push(token);
        Box::pin(async { Ok(()) })
    }
}

/// What the fake helper does with a spawn.
#[derive(Clone, Copy)]
enum Script {
    /// Prints a line and exits with this code.
    Exit(i32),
    /// Runs until a signal, then reports the kill.
    Hang,
    Refuse(&'static str),
    Fail(&'static str),
    /// The helper cannot be reached.
    Unreachable,
}

struct Helper {
    script: Script,
    spawns: Mutex<Vec<SpawnRequest>>,
    signals: Arc<Mutex<Vec<Signal>>>,
}

impl Helper {
    fn new(script: Script) -> Arc<Self> {
        Arc::new(Self {
            script,
            spawns: Mutex::new(Vec::new()),
            signals: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn spawned(&self) -> Vec<SpawnRequest> {
        self.spawns.lock().unwrap().clone()
    }
}

impl Launch for Helper {
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ServiceProcess, String>> {
        self.spawns.lock().unwrap().push(request);
        let script = self.script;
        let seen = Arc::clone(&self.signals);
        Box::pin(async move {
            if matches!(script, Script::Unreachable) {
                return Err("connection refused".into());
            }
            let (tx, rx) = mpsc::channel(16);
            let (signals, mut signal_rx) = mpsc::channel(4);
            tokio::spawn(async move {
                let exited = |code, signal: Option<&str>| {
                    ServiceEvent::Exited(ExitInfo {
                        code,
                        signal: signal.map(str::to_owned),
                        oom_kill: false,
                    })
                };
                match script {
                    Script::Exit(code) => {
                        let _ = tx.send(ServiceEvent::Started { pid: Some(9) }).await;
                        let _ = tx
                            .send(ServiceEvent::Output {
                                stderr: false,
                                bytes: b"hello from lisa\n".to_vec(),
                            })
                            .await;
                        let _ = tx.send(exited(Some(code), None)).await;
                    }
                    Script::Hang => {
                        let _ = tx.send(ServiceEvent::Started { pid: Some(9) }).await;
                        if let Some(signal) = signal_rx.recv().await {
                            seen.lock().unwrap().push(signal);
                            let _ = tx.send(exited(None, Some("KILL"))).await;
                        }
                    }
                    Script::Refuse(code) => {
                        let _ = tx
                            .send(ServiceEvent::Refused {
                                code: code.into(),
                                message: "refused".into(),
                            })
                            .await;
                    }
                    Script::Fail(why) => {
                        let _ = tx.send(ServiceEvent::Failed(why.into())).await;
                    }
                    Script::Unreachable => {}
                }
                // Keep the channel open as a helper would.
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
            Ok(ServiceProcess {
                events: rx,
                signals,
            })
        })
    }
}

/// A clock the test moves.
struct TestClock(watch::Sender<DateTime<Utc>>);

impl TestClock {
    fn at(now: &str) -> Arc<Self> {
        Arc::new(Self(watch::channel(t(now)).0))
    }

    fn set(&self, now: &str) {
        self.0.send_replace(t(now));
    }
}

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.borrow()
    }

    fn sleep_until(&self, at: DateTime<Utc>) -> BoxFut<'_, ()> {
        let mut rx = self.0.subscribe();
        Box::pin(async move {
            loop {
                if *rx.borrow_and_update() >= at {
                    return;
                }
                if rx.changed().await.is_err() {
                    return std::future::pending().await;
                }
            }
        })
    }
}

fn runner(
    kernel: &Booted,
    runs: &Arc<Runs>,
    helper: &Arc<Helper>,
    clock: Arc<dyn Clock>,
) -> Runner {
    Runner {
        paths: kernel.paths.clone(),
        sessions: kernel.session_service.clone().unwrap(),
        runs: Arc::clone(runs) as Arc<dyn RunEnvSource>,
        launch: Arc::clone(helper) as Arc<dyn Launch>,
        stopped: Arc::clone(&kernel.stopped),
        basic: BasicRequests {
            path: "/usr/bin:/bin".into(),
            network: NetworkNeed::GatewayOnly,
            require: Requirements {
                landlock: true,
                seccomp: true,
                cgroup: false,
            },
        },
        logs_dir: kernel.paths.logs_dir(),
        log_max_bytes: 1 << 20,
        log_keep: 2,
        clock,
    }
}

/// LISA has been born (`$LISA_HOME/soul/seed.json`).
fn born(kernel: &Booted) {
    let soul = kernel.paths.lisa_home().join("soul");
    fs::create_dir_all(&soul).unwrap();
    fs::write(soul.join("seed.json"), "{}").unwrap();
}

async fn view(kernel: &Booted, id: SessionId) -> FullView {
    let sessions = kernel.session_service.as_ref().unwrap();
    match sessions.get(Principal::Kernel, id, 0).await.unwrap() {
        SessionView::Full(view) => *view,
        SessionView::Corrupt { .. } => panic!("corrupt"),
    }
}

fn no_cancel() -> watch::Receiver<bool> {
    watch::channel(false).1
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

/// T11 §4.3: one run is a `Heartbeat` session created for the harness and
/// tainted `unknown: taint-untracked:heartbeat`, a `heartbeat` token bound
/// to it with the manifest's budget and a ttl past the wall time, LISA's
/// command line spawned as `harness` (`kind = exec`, gateway only, the
/// session and the token's model variables in its environment, the wall
/// time as its limit), its output in `logs/schedule-<name>.log`; then the
/// token revoked and the session closed.
#[tokio::test]
async fn a_run_is_a_heartbeat_session_a_token_and_lisas_command() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Exit(0));
    let r = runner(&kernel, &runs, &helper, Arc::new(SystemClock));
    let m = manifest("beat", "", "[budget]\nrequests = 5\nwall_seconds = 600\n");
    let due = t("2026-12-06T12:01:00Z");
    let last = r.run_once(&m, due, no_cancel()).await;
    assert_eq!(
        (last.outcome, last.exit_code),
        (Outcome::Ran, Some(0)),
        "{last:?}"
    );
    assert_eq!(last.due, due);
    let session = last.session.unwrap();

    let issued = runs.issued.lock().unwrap().clone();
    assert_eq!(issued.len(), 1);
    let (bound, budget, ttl, token) = issued[0].clone();
    assert_eq!(bound, session);
    assert_eq!(budget, m.budget);
    assert_eq!(
        ttl,
        Duration::from_secs(600 + 60),
        "the wall time and a grace"
    );
    assert_eq!(runs.ended(), [token], "revoked");

    let spawns = helper.spawned();
    assert_eq!(spawns.len(), 1);
    let spawn = &spawns[0];
    assert_eq!(spawn.account, Account::Harness);
    assert_eq!(spawn.kind, SpawnKind::Exec);
    assert_eq!(spawn.network, NetworkNeed::GatewayOnly);
    assert_eq!(spawn.label, "schedule:beat");
    assert_eq!(spawn.limits.wall_seconds, 600);
    assert_eq!(
        spawn.args[spawn.args.len() - 3..],
        ["heartbeat", "run", "tidy"]
    );
    assert_eq!(spawn.env["ANDROMEDA_SESSION"], session.to_string());
    assert_eq!(spawn.env["ANDROMEDA_LISA_SURFACE"], "heartbeat");
    assert_eq!(spawn.env["ANTHROPIC_API_KEY"], format!("run-{token}"));
    assert!(
        !spawn.env.contains_key("LISA_WEB_TOKEN"),
        "a run serves nothing"
    );

    let view = view(&kernel, session).await;
    assert_eq!(view.origin, SessionOrigin::Heartbeat);
    assert_eq!(view.created_by, Principal::Harness);
    assert!(view.closed.is_some(), "closed after the run");
    let taint: Vec<_> = view
        .taint
        .sources
        .iter()
        .map(|s| (s.kind, s.reference.as_str()))
        .collect();
    assert_eq!(taint, [(TaintKind::Unknown, "taint-untracked:heartbeat")]);
    let log = fs::read_to_string(kernel.paths.logs_dir().join("schedule-beat.log")).unwrap();
    assert!(log.contains("hello from lisa"), "{log}");
    kernel.stop("test").await;
}

/// A run that outlives its wall time (the smaller of the session's and the
/// manifest's) is killed, process group and all; its token is revoked and
/// its session closed all the same.
#[tokio::test]
async fn a_run_is_killed_at_its_wall_time_and_still_closed() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Hang);
    let r = runner(&kernel, &runs, &helper, Arc::new(SystemClock));
    let m = manifest("beat", "", "[budget]\nwall_seconds = 1\n");
    let started = std::time::Instant::now();
    let last = r.run_once(&m, t("2026-12-06T12:01:00Z"), no_cancel()).await;
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert_eq!(last.outcome, Outcome::Killed, "{last:?}");
    assert_eq!(last.detail.as_deref(), Some("killed at its wall time"));
    assert_eq!(*helper.signals.lock().unwrap(), [Signal::Kill]);
    assert_eq!(runs.ended(), runs.tokens());
    assert!(view(&kernel, last.session.unwrap()).await.closed.is_some());
    kernel.stop("test").await;
}

/// What is skipped and what fails: an emergency stop and an unborn LISA
/// start nothing (no session, no token); a refused token, an unreachable
/// helper, a spawn blocked by a stop and the helper's E2BIG skip the run;
/// another refusal or failure fails it. Whatever happened, no token stays
/// unrevoked and no session stays open.
#[tokio::test]
async fn runs_are_skipped_or_failed_and_never_leave_a_token_or_session() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let due = t("2026-12-06T12:01:00Z");
    let m = manifest("beat", "", "");
    let check = |runs: &Runs, helper: &Helper, spawned: usize| {
        assert_eq!(runs.ended(), runs.tokens(), "every token revoked");
        assert_eq!(helper.spawned().len(), spawned);
    };

    // Not born: nothing at all.
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Exit(0));
    let r = runner(&kernel, &runs, &helper, Arc::new(SystemClock));
    let last = r.run_once(&m, due, no_cancel()).await;
    assert_eq!(last.outcome, Outcome::Skipped);
    assert!(last.detail.unwrap().contains("born"));
    assert_eq!((last.session, runs.tokens().len()), (None, 0));
    check(&runs, &helper, 0);
    born(&kernel);

    // An emergency stop: nothing at all.
    kernel.stopped.store(true, Ordering::SeqCst);
    let last = r.run_once(&m, due, no_cancel()).await;
    assert_eq!(last.outcome, Outcome::Skipped);
    assert!(last.detail.unwrap().contains("emergency stop"));
    assert_eq!((last.session, runs.tokens().len()), (None, 0));
    kernel.stopped.store(false, Ordering::SeqCst);

    // No token: the session is closed, nothing spawned.
    let refusing = Arc::new(Runs {
        refuse: Some("the gateway is stopped".into()),
        ..Runs::default()
    });
    let r = runner(&kernel, &refusing, &helper, Arc::new(SystemClock));
    let last = r.run_once(&m, due, no_cancel()).await;
    assert_eq!(last.outcome, Outcome::Skipped);
    assert!(last.detail.as_deref().unwrap().contains("no gateway token"));
    assert!(view(&kernel, last.session.unwrap()).await.closed.is_some());
    check(&refusing, &helper, 0);

    for (script, outcome, needle) in [
        (
            Script::Unreachable,
            Outcome::Skipped,
            "helper is unavailable",
        ),
        (
            Script::Refuse("blocked"),
            Outcome::Skipped,
            "emergency stop",
        ),
        (
            Script::Fail("execve: Argument list too long (E2BIG)"),
            Outcome::Skipped,
            "too long",
        ),
        (
            Script::Refuse("profile_unknown"),
            Outcome::Failed,
            "profile_unknown",
        ),
        (
            Script::Fail("the launcher failed at step 3"),
            Outcome::Failed,
            "step 3",
        ),
    ] {
        let runs = Arc::new(Runs::default());
        let helper = Helper::new(script);
        let r = runner(&kernel, &runs, &helper, Arc::new(SystemClock));
        let last = r.run_once(&m, due, no_cancel()).await;
        assert_eq!(last.outcome, outcome, "{last:?}");
        assert!(last.detail.as_deref().unwrap().contains(needle), "{last:?}");
        assert!(view(&kernel, last.session.unwrap()).await.closed.is_some());
        assert_eq!(runs.tokens().len(), 1);
        check(&runs, &helper, 1);
    }
    kernel.stop("test").await;
}

/// T04 §4.7: runs come at their time, none is made up at the start; one
/// due while the previous still runs is skipped (`skip_if_running`); one
/// whose time passed while the scheduler could not wake is missed, not
/// made up; shutdown kills the run in progress, whose token is revoked
/// and session closed. The last run is kept in `kernel/scheduler/
/// state.json` (0600, in a 0700 directory).
#[tokio::test]
async fn the_scheduler_runs_on_time_skips_and_never_makes_up() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Hang);
    let clock = TestClock::at("2026-12-06T12:00:30Z");
    let m = manifest("beat", "skip_if_running = true", "");
    let scheduler = Scheduler::start(
        runner(
            &kernel,
            &runs,
            &helper,
            Arc::clone(&clock) as Arc<dyn Clock>,
        ),
        Loaded {
            schedules: vec![m],
            refused: vec![],
        },
    );
    let next = |s: &Scheduler| s.status()[0].next;
    let last = |s: &Scheduler| s.status()[0].last.clone();
    wait_for("the first time", || {
        next(&scheduler) == Some(t("2026-12-06T12:01:00Z"))
    })
    .await;
    assert!(helper.spawned().is_empty(), "nothing made up at the start");

    clock.set("2026-12-06T12:01:00Z");
    wait_for("the first run", || helper.spawned().len() == 1).await;
    assert_eq!(scheduler.status()[0].running, 1);

    wait_for("the second time", || {
        next(&scheduler) == Some(t("2026-12-06T12:02:00Z"))
    })
    .await;
    clock.set("2026-12-06T12:02:00Z");
    wait_for("a skip", || last(&scheduler).is_some()).await;
    let skipped = last(&scheduler).unwrap();
    assert_eq!(skipped.outcome, Outcome::Skipped);
    assert!(skipped.detail.unwrap().contains("still running"));
    assert_eq!(helper.spawned().len(), 1);

    wait_for("the third time", || {
        next(&scheduler) == Some(t("2026-12-06T12:03:00Z"))
    })
    .await;
    clock.set("2026-12-06T12:10:00Z");
    wait_for("a miss", || {
        last(&scheduler).is_some_and(|l| l.outcome == Outcome::Missed)
    })
    .await;
    wait_for("after the miss", || {
        next(&scheduler) == Some(t("2026-12-06T12:11:00Z"))
    })
    .await;
    assert_eq!(helper.spawned().len(), 1, "missed runs are not made up");

    scheduler.stop().await;
    let killed = last(&scheduler).unwrap();
    assert_eq!(killed.outcome, Outcome::Killed, "{killed:?}");
    assert_eq!(killed.due, t("2026-12-06T12:01:00Z"));
    assert_eq!(killed.detail.as_deref(), Some("killed at shutdown"));
    assert_eq!(runs.ended(), runs.tokens());
    assert!(
        view(&kernel, killed.session.unwrap())
            .await
            .closed
            .is_some()
    );

    let path = state_path(&kernel.paths);
    assert_eq!(load_state(&path).schedules["beat"], killed);
    let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    kernel.stop("test").await;
}

/// A due time already run (the state says so: the clock went back, or a
/// restart) does not run again; during an emergency stop every run is
/// skipped, and the next one after the stop runs.
#[tokio::test]
async fn a_due_time_runs_once_and_never_during_a_stop() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let path = state_path(&kernel.paths);
    let mut state = State::default();
    state.schedules.insert(
        "beat".into(),
        LastRun {
            due: t("2026-12-06T12:01:00Z"),
            at: t("2026-12-06T12:01:00Z"),
            outcome: Outcome::Ran,
            exit_code: Some(0),
            detail: None,
            session: None,
        },
    );
    save_state(&path, &state).unwrap();
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Exit(0));
    let clock = TestClock::at("2026-12-06T12:00:30Z");
    let scheduler = Scheduler::start(
        runner(
            &kernel,
            &runs,
            &helper,
            Arc::clone(&clock) as Arc<dyn Clock>,
        ),
        Loaded {
            schedules: vec![manifest("beat", "", "")],
            refused: vec![],
        },
    );
    let next = |s: &Scheduler| s.status()[0].next;
    let last = |s: &Scheduler| s.status()[0].last.clone().unwrap();
    wait_for("12:01", || {
        next(&scheduler) == Some(t("2026-12-06T12:01:00Z"))
    })
    .await;
    clock.set("2026-12-06T12:01:00Z");
    wait_for("12:02", || {
        next(&scheduler) == Some(t("2026-12-06T12:02:00Z"))
    })
    .await;
    assert!(helper.spawned().is_empty(), "12:01 already ran");

    kernel.stopped.store(true, Ordering::SeqCst);
    clock.set("2026-12-06T12:02:00Z");
    wait_for("a skip", || {
        last(&scheduler).due == t("2026-12-06T12:02:00Z")
    })
    .await;
    assert_eq!(last(&scheduler).outcome, Outcome::Skipped);
    assert!(helper.spawned().is_empty(), "nothing during the stop");

    kernel.stopped.store(false, Ordering::SeqCst);
    wait_for("12:03", || {
        next(&scheduler) == Some(t("2026-12-06T12:03:00Z"))
    })
    .await;
    clock.set("2026-12-06T12:03:00Z");
    wait_for("a run", || {
        last(&scheduler).due == t("2026-12-06T12:03:00Z")
    })
    .await;
    assert_eq!(last(&scheduler).outcome, Outcome::Ran);
    assert_eq!(helper.spawned().len(), 1);
    scheduler.stop().await;
    kernel.stop("test").await;
}

/// T04-11: a reload runs the new generation's schedules from now on: a
/// schedule gone no longer runs, a new one waits for its next time
/// (nothing made up). A set with a refused manifest is not taken, and a
/// stopped scheduler takes none.
#[tokio::test]
async fn a_reload_runs_the_new_schedules_from_now() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Exit(0));
    let clock = TestClock::at("2026-12-06T12:00:30Z");
    let scheduler = Scheduler::start(
        runner(
            &kernel,
            &runs,
            &helper,
            Arc::clone(&clock) as Arc<dyn Clock>,
        ),
        Loaded {
            schedules: vec![manifest("beat", "", "")],
            refused: vec![],
        },
    );
    let names = |s: &Scheduler| -> Vec<String> { s.status().into_iter().map(|s| s.name).collect() };
    wait_for("beat waits", || {
        scheduler.status()[0].next == Some(t("2026-12-06T12:01:00Z"))
    })
    .await;

    let refused = Loaded {
        schedules: vec![manifest("other", "", "")],
        refused: vec![("harness/schedules/bad.toml".into(), "bad.toml: no".into())],
    };
    let err = scheduler.reload(refused).await.unwrap_err();
    assert!(err.contains("bad.toml: no"), "{err}");
    assert_eq!(names(&scheduler), ["beat"]);

    let other = Loaded {
        schedules: vec![manifest("other", "", "")],
        refused: vec![],
    };
    scheduler.reload(other).await.unwrap();
    assert_eq!(names(&scheduler), ["other"]);
    wait_for("other waits", || {
        scheduler.status()[0].next == Some(t("2026-12-06T12:01:00Z"))
    })
    .await;
    clock.set("2026-12-06T12:01:00Z");
    wait_for("a run", || !helper.spawned().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(helper.spawned().len(), 1, "beat no longer runs");
    wait_for("its record", || scheduler.status()[0].last.is_some()).await;
    let state = load_state(&state_path(&kernel.paths));
    assert!(state.schedules.contains_key("other"));
    assert!(!state.schedules.contains_key("beat"));

    scheduler.stop().await;
    assert!(
        scheduler.reload(Loaded::default()).await.is_err(),
        "stopped"
    );
    kernel.stop("test").await;
}

/// The jitter is 0 to its maximum, the same for the same schedule and
/// time (a restart does not move a run), and spreads schedules due
/// together; the wall time is the smaller limit, 1800 s with none, and a
/// limit of 0 is none.
#[test]
fn jitter_and_wall_time() {
    let due = t("2026-12-06T12:00:00Z");
    assert_eq!(jitter("beat", due, 0), 0);
    let all: Vec<u64> = (0..50).map(|n| jitter(&format!("s{n}"), due, 60)).collect();
    assert!(all.iter().all(|j| *j <= 60));
    assert!(all.iter().any(|j| *j != all[0]), "spread");
    assert_eq!(jitter("beat", due, 60), jitter("beat", due, 60));
    let budget = |w: Option<u64>| andromeda_core::Budget {
        wall_seconds: w,
        ..andromeda_core::Budget::default()
    };
    assert_eq!(
        wall_seconds(&budget(Some(1800)), Some(&budget(Some(60)))),
        60
    );
    assert_eq!(wall_seconds(&budget(Some(30)), Some(&budget(Some(60)))), 30);
    assert_eq!(wall_seconds(&budget(Some(900)), None), 900);
    assert_eq!(wall_seconds(&budget(None), None), 1800);
    // 0 is "may not execute" (a personal posture), not a wall time.
    assert_eq!(wall_seconds(&budget(Some(0)), None), 1800);
    assert_eq!(wall_seconds(&budget(Some(0)), Some(&budget(Some(60)))), 60);
    // A session's budget may allow more than the helper runs one process.
    assert_eq!(wall_seconds(&budget(Some(86_400)), None), 14_400);
}

/// A state file that cannot be read starts afresh.
#[test]
fn an_unreadable_state_starts_afresh() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scheduler/state.json");
    assert_eq!(load_state(&path), State::default());
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "{ not json").unwrap();
    assert_eq!(load_state(&path), State::default());
}
