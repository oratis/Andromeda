#![cfg(unix)]
//! T04-9: loading the generation's schedules (part 1) and running them
//! (part 2, startup step 14; T04 §4.7, T11 §4.3).

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{InstallLayout, NetworkNeed, Paths, PathsConfig, Principal, SessionId};
use andromeda_core::{SessionOrigin, TaintKind};
use andromeda_daemon::boot::Booted;
use andromeda_daemon::gateway::{RunEnv, RunEnvSource};
use andromeda_daemon::scheduler::{
    Clock, HeldSession, LastRun, Loaded, Outcome, Runner, Scheduler, State, SystemClock, jitter,
    load, load_state, save_state, state_path, wall_seconds,
};
use andromeda_daemon::start::LisaPreflight;
use andromeda_daemon::stop::{HookFuture, StopHooks};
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

/// Steps 10–11's run tokens, recorded; `refuse` refuses every one;
/// `slow_end` makes each revocation take that long.
#[derive(Default)]
struct Runs {
    refuse: Option<String>,
    slow_end: Option<Duration>,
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
        let slow = self.slow_end;
        Box::pin(async move {
            if let Some(slow) = slow {
                tokio::time::sleep(slow).await;
            }
            Ok(())
        })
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
    /// The spawn never answers.
    Stuck,
}

fn exited(code: Option<i32>, signal: Option<&str>) -> ServiceEvent {
    ServiceEvent::Exited(ExitInfo {
        code,
        signal: signal.map(str::to_owned),
        oom_kill: false,
    })
}

struct Helper {
    script: Script,
    spawns: Mutex<Vec<SpawnRequest>>,
    signals: Arc<Mutex<Vec<Signal>>>,
    /// The processes running (`Hang`), for [`Helper::kill_all`].
    live: Arc<Mutex<Vec<mpsc::Sender<ServiceEvent>>>>,
}

impl Helper {
    fn new(script: Script) -> Arc<Self> {
        Arc::new(Self {
            script,
            spawns: Mutex::new(Vec::new()),
            signals: Arc::new(Mutex::new(Vec::new())),
            live: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn spawned(&self) -> Vec<SpawnRequest> {
        self.spawns.lock().unwrap().clone()
    }

    /// `kill_all{harness}`: every process running is killed (the helper
    /// reports each exit by `KILL`); how many.
    async fn kill_all(&self) -> u64 {
        let live: Vec<_> = std::mem::take(&mut *self.live.lock().unwrap());
        for process in &live {
            let _ = process.send(exited(None, Some("KILL"))).await;
        }
        live.len() as u64
    }
}

impl Launch for Helper {
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ServiceProcess, String>> {
        self.spawns.lock().unwrap().push(request);
        let script = self.script;
        let seen = Arc::clone(&self.signals);
        let live = Arc::clone(&self.live);
        Box::pin(async move {
            match script {
                Script::Unreachable => return Err("connection refused".into()),
                Script::Stuck => return std::future::pending().await,
                _ => {}
            }
            let (tx, rx) = mpsc::channel(16);
            if matches!(script, Script::Hang) {
                live.lock().unwrap().push(tx.clone());
            }
            let (signals, mut signal_rx) = mpsc::channel(4);
            tokio::spawn(async move {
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
                    Script::Unreachable | Script::Stuck => {}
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

    /// The system's sleeps for a duration, so a clock set back does not
    /// keep it asleep: this one wakes then too.
    fn sleep_until(&self, at: DateTime<Utc>) -> BoxFut<'_, ()> {
        let mut rx = self.0.subscribe();
        let from = *rx.borrow();
        Box::pin(async move {
            loop {
                let now = *rx.borrow_and_update();
                if now >= at || now < from {
                    return;
                }
                if rx.changed().await.is_err() {
                    return std::future::pending().await;
                }
            }
        })
    }
}

/// T11 §4.2.4's P1, passing (no LISA is installed here) or failing.
struct Preflight(Option<&'static str>);

impl LisaPreflight for Preflight {
    fn check(&self, _paths: &Paths) -> BoxFut<'_, Result<(), String>> {
        let out = self.0.map_or(Ok(()), |why| Err(why.to_owned()));
        Box::pin(async move { out })
    }
}

fn runner(
    kernel: &Booted,
    runs: &Arc<Runs>,
    helper: &Arc<Helper>,
    clock: Arc<dyn Clock>,
) -> Runner {
    runner_with(
        kernel,
        Arc::clone(runs) as Arc<dyn RunEnvSource>,
        Arc::clone(helper) as Arc<dyn Launch>,
        clock,
    )
}

fn runner_with(
    kernel: &Booted,
    runs: Arc<dyn RunEnvSource>,
    launch: Arc<dyn Launch>,
    clock: Arc<dyn Clock>,
) -> Runner {
    Runner {
        paths: kernel.paths.clone(),
        sessions: kernel.session_service.clone().unwrap(),
        runs,
        launch,
        stopped: Arc::clone(&kernel.stopped),
        safe_mode: kernel.safe_mode.clone(),
        preflight: Arc::new(Preflight(None)),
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

    scheduler.stop(Duration::from_secs(5)).await;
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
    assert_eq!(
        last(&scheduler).outcome,
        Outcome::Ran,
        "{:?}",
        last(&scheduler)
    );
    assert_eq!(helper.spawned().len(), 1);
    scheduler.stop(Duration::from_secs(5)).await;
    kernel.stop("test").await;
}

/// A clock that was a year ahead when the kernel started, and was then
/// corrected: the schedule goes by the corrected clock at the next look
/// instead of waiting a year. A due time already run is not run again when
/// the clock is set back within the interval, its run still going (so not
/// recorded yet).
#[tokio::test]
async fn a_clock_set_back_does_not_hold_a_schedule() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Hang);
    let clock = TestClock::at("2027-12-06T12:00:30Z");
    let scheduler = Scheduler::start(
        runner(
            &kernel,
            &runs,
            &helper,
            Arc::clone(&clock) as Arc<dyn Clock>,
        ),
        Loaded {
            schedules: vec![manifest("beat", "skip_if_running = false", "")],
            refused: vec![],
        },
    );
    let next = |at: &str| {
        let (at, scheduler) = (t(at), &scheduler);
        move || scheduler.status()[0].next == Some(at)
    };
    wait_for("a year ahead", next("2027-12-06T12:01:00Z")).await;
    clock.set("2026-12-06T12:00:30Z");
    wait_for("the right year", next("2026-12-06T12:01:00Z")).await;
    assert_eq!(helper.spawned().len(), 0);
    clock.set("2026-12-06T12:01:00Z");
    wait_for("its run", || helper.spawned().len() == 1).await;

    wait_for("the one after", next("2026-12-06T12:02:00Z")).await;
    clock.set("2026-12-06T12:00:50Z");
    wait_for("12:01 again", next("2026-12-06T12:01:00Z")).await;
    clock.set("2026-12-06T12:01:00Z");
    wait_for("12:02 again", next("2026-12-06T12:02:00Z")).await;
    assert_eq!(scheduler.status()[0].running, 1, "12:01 is still running");
    clock.set("2026-12-06T12:02:00Z");
    wait_for("the second run", || helper.spawned().len() == 2).await;
    scheduler.stop(Duration::from_secs(5)).await;
    kernel.stop("test").await;
}

/// A step back of a few seconds while a due time waits out its jitter does
/// not drop it: it still runs, at the same time.
#[tokio::test]
async fn a_clock_set_back_during_the_jitter_keeps_the_run() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Exit(0));
    let due = t("2026-12-06T12:01:00Z");
    // A name whose jitter leaves room for the steps below.
    let name = (0..100)
        .map(|n| format!("beat{n}"))
        .find(|name| jitter(name, due, 30) >= 20)
        .unwrap();
    let at = due + chrono::TimeDelta::seconds(i64::try_from(jitter(&name, due, 30)).unwrap());
    // The scheduler looks again after a minute: at 12:01:10, then earlier.
    let clock = TestClock::at("2026-12-06T12:00:00Z");
    let scheduler = Scheduler::start(
        runner(
            &kernel,
            &runs,
            &helper,
            Arc::clone(&clock) as Arc<dyn Clock>,
        ),
        Loaded {
            schedules: vec![manifest(&name, "jitter_seconds = 30", "")],
            refused: vec![],
        },
    );
    wait_for("its time", || scheduler.status()[0].next == Some(at)).await;
    for now in ["2026-12-06T12:01:10Z", "2026-12-06T12:01:05Z"] {
        clock.set(now);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(scheduler.status()[0].next, Some(at), "at {now}");
    }
    clock.0.send_replace(at);
    wait_for("the run", || {
        scheduler.status()[0]
            .last
            .as_ref()
            .is_some_and(|last| last.due == due && last.outcome == Outcome::Ran)
    })
    .await;
    assert_eq!(helper.spawned().len(), 1);
    scheduler.stop(Duration::from_secs(5)).await;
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
    // The record is in memory before its write (`Scheduler::record`): wait
    // for it on disk, as the other tests do.
    let on_disk = || load_state(&state_path(&kernel.paths));
    wait_for("its record on disk", || {
        on_disk().schedules.contains_key("other")
    })
    .await;
    assert!(!on_disk().schedules.contains_key("beat"));

    scheduler.stop(Duration::from_secs(5)).await;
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

/// A state file that cannot be read reads as an empty one (`load_state`
/// only reads; a start moves it aside first,
/// `an_unreadable_state_is_moved_aside_at_the_start`).
#[test]
fn an_unreadable_state_starts_afresh() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scheduler/state.json");
    assert_eq!(load_state(&path), State::default());
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "{ not json").unwrap();
    assert_eq!(load_state(&path), State::default());
}

// ---- #325 review: safe mode, the preflight, a stop or shutdown that
// comes during a run, abandoned runs, step 14's wiring ----

/// Safe mode entered for `lisa` (as its crash loop would), no rollback.
async fn enter_safe_mode(kernel: &Booted) {
    let failure = andromeda_daemon::supervisor::CriticalFailure {
        service: "lisa".into(),
        restarts: 5,
        window_seconds: 300,
        last_exit: None,
        reason: "test".into(),
    };
    let generations = andromeda_daemon::safe_mode::Generations {
        current: kernel.generation,
        good: Some(kernel.generation),
        rolled_back_to: None,
    };
    kernel
        .safe_mode
        .enter(
            &failure,
            generations,
            &andromeda_daemon::safe_mode::NoRollback,
            Utc::now(),
        )
        .await
        .unwrap();
}

/// The schedule's next time is `at`, then the clock is set to it.
async fn come(scheduler: &Scheduler, clock: &TestClock, at: &str) {
    wait_for(at, || scheduler.status()[0].next == Some(t(at))).await;
    clock.set(at);
}

/// The schedule's last run is the one due at `due`.
async fn last_due(scheduler: &Scheduler, due: &str) -> LastRun {
    wait_for(due, || {
        scheduler.status()[0]
            .last
            .as_ref()
            .is_some_and(|l| l.due == t(due))
    })
    .await;
    scheduler.status()[0].last.clone().unwrap()
}

/// F07 §4.3 step 3 (#325 review blocker 2): while safe mode is active the
/// scheduler is paused. A run due then makes nothing (no session, no
/// token, no spawn) and is recorded skipped with the reason, as other
/// skips are (`state.json` and the log); once safe mode is over, the next
/// one runs.
#[tokio::test]
async fn safe_mode_pauses_the_scheduler() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    enter_safe_mode(&kernel).await;
    assert!(kernel.safe_mode.health().active);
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
    come(&scheduler, &clock, "2026-12-06T12:01:00Z").await;
    let skipped = last_due(&scheduler, "2026-12-06T12:01:00Z").await;
    assert_eq!(skipped.outcome, Outcome::Skipped, "{skipped:?}");
    assert!(
        skipped.detail.as_deref().unwrap().contains("safe mode"),
        "{skipped:?}"
    );
    assert_eq!(skipped.session, None, "no session");
    assert!(runs.tokens().is_empty(), "no token");
    assert!(helper.spawned().is_empty(), "nothing spawned");
    wait_for("the skip on disk", || {
        load_state(&state_path(&kernel.paths))
            .schedules
            .get("beat")
            .is_some_and(|l| l.detail.as_deref().is_some_and(|d| d.contains("safe mode")))
    })
    .await;

    assert!(kernel.safe_mode.clear("lisa", true).await.unwrap());
    come(&scheduler, &clock, "2026-12-06T12:02:00Z").await;
    let ran = last_due(&scheduler, "2026-12-06T12:02:00Z").await;
    assert_eq!(ran.outcome, Outcome::Ran, "{ran:?}");
    assert_eq!(helper.spawned().len(), 1);
    scheduler.stop(Duration::from_secs(5)).await;
    kernel.stop("test").await;
}

/// T11 §4.2.4's P1 before each run, as step 13 runs it before each start
/// of `lisa` (#325 review minor 3): a LISA that is not the locked one is
/// never run; the run is skipped with the reason, nothing made.
#[tokio::test]
async fn a_lisa_that_fails_preflight_is_never_run() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Exit(0));
    let mut r = runner(&kernel, &runs, &helper, Arc::new(SystemClock));
    r.preflight = Arc::new(Preflight(Some(
        "preflight P1: expected LISA 0.34.0, found LISA 0.33.0",
    )));
    let last = r
        .run_once(
            &manifest("beat", "", ""),
            t("2026-12-06T12:01:00Z"),
            no_cancel(),
        )
        .await;
    assert_eq!(last.outcome, Outcome::Skipped, "{last:?}");
    let detail = last.detail.unwrap();
    assert!(
        detail.contains("preflight") && detail.contains("0.33.0"),
        "{detail}"
    );
    assert_eq!(last.session, None);
    assert!(runs.tokens().is_empty(), "no token");
    assert!(helper.spawned().is_empty(), "never run");
    kernel.stop("test").await;
}

/// Steps 10–11's run tokens, with something that happens while one is
/// being issued (a stop, the shutdown).
struct During {
    runs: Arc<Runs>,
    then: Box<dyn Fn() + Send + Sync>,
}

impl RunEnvSource for During {
    fn for_run(
        &self,
        session: SessionId,
        budget: Option<andromeda_core::Budget>,
        ttl: Duration,
    ) -> BoxFut<'_, Result<RunEnv, String>> {
        (self.then)();
        self.runs.for_run(session, budget, ttl)
    }

    fn end_run(&self, token: Uuid) -> BoxFut<'_, Result<(), String>> {
        self.runs.end_run(token)
    }
}

/// #325 review minors 1, 2: a stop or the shutdown that comes after the
/// run's first check (here: while its token is issued) is seen again just
/// before the spawn. Nothing is spawned, the token is revoked and the
/// session closed.
#[tokio::test]
async fn a_stop_or_shutdown_during_the_runs_setup_spawns_nothing() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let m = manifest("beat", "", "");
    let due = t("2026-12-06T12:01:00Z");

    // The stop.
    let runs = Arc::new(Runs::default());
    let flag = Arc::clone(&kernel.stopped);
    let during = Arc::new(During {
        runs: Arc::clone(&runs),
        then: Box::new(move || flag.store(true, Ordering::SeqCst)),
    });
    let helper = Helper::new(Script::Exit(0));
    let r = runner_with(
        &kernel,
        during,
        Arc::clone(&helper) as Arc<dyn Launch>,
        Arc::new(SystemClock),
    );
    let last = r.run_once(&m, due, no_cancel()).await;
    assert_eq!(last.outcome, Outcome::Skipped, "{last:?}");
    assert!(last.detail.as_deref().unwrap().contains("emergency stop"));
    assert!(helper.spawned().is_empty(), "nothing spawned");
    assert_eq!((runs.tokens().len(), runs.ended()), (1, runs.tokens()));
    assert!(view(&kernel, last.session.unwrap()).await.closed.is_some());
    kernel.stopped.store(false, Ordering::SeqCst);

    // The shutdown.
    let runs = Arc::new(Runs::default());
    let (cancel, cancelled) = watch::channel(false);
    let cancel = Arc::new(cancel);
    let during = Arc::new(During {
        runs: Arc::clone(&runs),
        then: Box::new(move || {
            cancel.send_replace(true);
        }),
    });
    let r = runner_with(
        &kernel,
        during,
        Arc::clone(&helper) as Arc<dyn Launch>,
        Arc::new(SystemClock),
    );
    let last = r.run_once(&m, due, cancelled).await;
    assert_eq!(last.outcome, Outcome::Skipped, "{last:?}");
    assert!(last.detail.as_deref().unwrap().contains("shutting down"));
    assert!(helper.spawned().is_empty(), "nothing spawned");
    assert_eq!((runs.tokens().len(), runs.ended()), (1, runs.tokens()));
    assert!(view(&kernel, last.session.unwrap()).await.closed.is_some());
    kernel.stop("test").await;
}

/// A helper whose spawn returns only after the stop's flag was set (the
/// stop came while the spawn was on its way).
struct StopAsSpawned {
    helper: Arc<Helper>,
    stopped: Arc<AtomicBool>,
}

impl Launch for StopAsSpawned {
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ServiceProcess, String>> {
        let spawned = self.helper.spawn(request);
        Box::pin(async move {
            let process = spawned.await;
            self.stopped.store(true, Ordering::SeqCst);
            process
        })
    }
}

/// #325 review minor 1: a stop whose `kill_harness` ran before the
/// process existed cannot miss it. The flag is looked at again when the
/// spawn returns, and the run kills its own process: recorded `stopped`,
/// its token revoked and session closed, long before its wall time.
#[tokio::test]
async fn a_run_spawned_as_a_stop_comes_is_killed_and_recorded_stopped() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Hang);
    let launch = Arc::new(StopAsSpawned {
        helper: Arc::clone(&helper),
        stopped: Arc::clone(&kernel.stopped),
    });
    let r = runner_with(
        &kernel,
        Arc::clone(&runs) as Arc<dyn RunEnvSource>,
        launch,
        Arc::new(SystemClock),
    );
    let m = manifest("beat", "", "[budget]\nwall_seconds = 1\n");
    let last = r.run_once(&m, t("2026-12-06T12:01:00Z"), no_cancel()).await;
    assert_eq!(last.outcome, Outcome::Stopped, "{last:?}");
    assert!(
        last.detail.as_deref().unwrap().contains("emergency stop"),
        "{last:?}"
    );
    assert_eq!(*helper.signals.lock().unwrap(), [Signal::Kill]);
    assert_eq!(runs.ended(), runs.tokens());
    assert!(view(&kernel, last.session.unwrap()).await.closed.is_some());
    kernel.stop("test").await;
}

/// The stop as the kernel drives it, its gateway hook the real switch
/// (`GatewayStop`) and its `kill_harness` the fake helper's `kill_all`.
struct TestHooks {
    gateway: andromeda_daemon::gateway::GatewayStop,
    helper: Arc<Helper>,
}

impl StopHooks for TestHooks {
    fn gateway(&self, stopped: bool) -> HookFuture<'_, Result<(), String>> {
        Box::pin(self.gateway.set_stopped(stopped))
    }
    fn kill_agents(&self) -> HookFuture<'_, Result<u64, String>> {
        Box::pin(async { Ok(0) })
    }
    fn stop_services(&self) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn kill_harness(&self) -> HookFuture<'_, Result<u64, String>> {
        Box::pin(async { Ok(self.helper.kill_all().await) })
    }
    fn resume(&self) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// #325 review minor 1: a run an emergency stop ends mid-run (its
/// `kill_harness` kills LISA, which the helper reports as an exit by
/// `KILL`) is recorded `stopped`, never `ran` with no exit code; the
/// stop's gateway hook revoked its real token while it still ran.
#[tokio::test]
async fn a_stop_mid_run_revokes_its_token_and_is_recorded_stopped() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let helper = Helper::new(Script::Hang);
    kernel.emergency.set_hooks(Arc::new(TestHooks {
        gateway: kernel.model_gateway.stop_switch(),
        helper: Arc::clone(&helper),
    }));
    let r = Arc::new(runner_with(
        &kernel,
        Arc::clone(&kernel.gateway_start.runs),
        Arc::clone(&helper) as Arc<dyn Launch>,
        Arc::new(SystemClock),
    ));
    let run = {
        let r = Arc::clone(&r);
        tokio::spawn(async move {
            r.run_once(
                &manifest("beat", "", ""),
                t("2026-12-06T12:01:00Z"),
                no_cancel(),
            )
            .await
        })
    };
    wait_for("the spawn", || helper.spawned().len() == 1).await;
    let token = helper.spawned()[0].env["ANTHROPIC_API_KEY"].clone();
    let tokens = &kernel.model_gateway.tokens;
    assert!(
        tokens.verify(token.as_bytes(), Utc::now()).is_some(),
        "live"
    );

    let _ = kernel
        .emergency
        .stop(Principal::Operator, Some("test".into()), Utc::now())
        .await;
    assert!(
        tokens.verify(token.as_bytes(), Utc::now()).is_none(),
        "revoked by the stop"
    );
    let last = run.await.unwrap();
    assert_eq!(last.outcome, Outcome::Stopped, "{last:?}");
    assert_eq!(last.exit_code, None);
    assert_eq!(last.detail.as_deref(), Some("ended by an emergency stop"));
    assert!(view(&kernel, last.session.unwrap()).await.closed.is_some());
    kernel.stop("test").await;
}

/// #325 review minor 2: a run the shutdown abandons after its limit (here
/// a spawn that never answers) still has its token revoked and its session
/// closed, by the scheduler itself, within the limit; it is recorded
/// `killed`, abandoned.
#[tokio::test]
async fn a_run_abandoned_at_shutdown_still_gives_back_its_token_and_session() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Stuck);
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
    come(&scheduler, &clock, "2026-12-06T12:01:00Z").await;
    wait_for("the spawn", || helper.spawned().len() == 1).await;
    assert_eq!(runs.tokens().len(), 1);
    assert!(runs.ended().is_empty(), "still held");

    // The limit leaves the give-back its whole reserve (`ABANDON_WAIT`), as
    // `serve`'s does: half of 800 ms was too little under load. What a
    // give-back cut short leaves is given back at the next start
    // (`a_run_the_shutdown_could_not_give_back_is_given_back_at_the_next_start`).
    let started = std::time::Instant::now();
    scheduler.stop(Duration::from_secs(2)).await;
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "within its limit"
    );
    assert_eq!(runs.ended(), runs.tokens(), "revoked");
    let last = scheduler.status()[0].last.clone().unwrap();
    assert_eq!(last.outcome, Outcome::Killed, "{last:?}");
    assert!(last.detail.as_deref().unwrap().contains("abandoned"));
    assert!(view(&kernel, last.session.unwrap()).await.closed.is_some());
    assert_eq!(
        load_state(&state_path(&kernel.paths)).schedules["beat"],
        last
    );
    kernel.stop("test").await;
}

/// A shutdown whose limit runs out while it gives back an abandoned run
/// (here the token's revocation outlasts it) leaves the run's session open
/// and noted in `state.json`. The next start closes it and records the run
/// `killed`, instead of leaving it open until its envelope expires (an
/// hour for the heartbeat template). The token needs nothing more: step
/// 10 revokes every run token at a start.
#[tokio::test]
async fn a_run_the_shutdown_could_not_give_back_is_given_back_at_the_next_start() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs {
        slow_end: Some(Duration::from_secs(5)),
        ..Runs::default()
    });
    let helper = Helper::new(Script::Stuck);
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
    come(&scheduler, &clock, "2026-12-06T12:01:00Z").await;
    wait_for("the spawn", || helper.spawned().len() == 1).await;
    let session = runs.issued.lock().unwrap()[0].0;
    let noted = load_state(&state_path(&kernel.paths));
    assert_eq!(
        noted.held.get(&session).map(|h| h.schedule.as_str()),
        Some("beat"),
        "noted while the run holds it"
    );

    scheduler.stop(Duration::from_millis(800)).await;
    assert!(
        view(&kernel, session).await.closed.is_none(),
        "the give-back was cut short"
    );
    assert!(
        load_state(&state_path(&kernel.paths))
            .held
            .contains_key(&session),
        "still noted"
    );

    // The next start: a new scheduler on the same volume.
    let again = Scheduler::start(
        runner(
            &kernel,
            &Arc::new(Runs::default()),
            &Helper::new(Script::Exit(0)),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ),
        Loaded {
            schedules: vec![manifest("beat", "", "")],
            refused: vec![],
        },
    );
    let mut closed = None;
    for _ in 0..500 {
        closed = view(&kernel, session).await.closed;
        if closed.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(closed.is_some(), "given back at the next start");
    wait_for("its record on disk", || {
        load_state(&state_path(&kernel.paths)).held.is_empty()
    })
    .await;
    let last = load_state(&state_path(&kernel.paths)).schedules["beat"].clone();
    assert_eq!(last.outcome, Outcome::Killed, "{last:?}");
    assert_eq!(last.due, t("2026-12-06T12:01:00Z"));
    assert_eq!(last.session, Some(session));
    assert!(
        last.detail
            .as_deref()
            .unwrap()
            .contains("abandoned when andromedad last stopped"),
        "{last:?}"
    );
    again.stop(Duration::from_secs(5)).await;
    kernel.stop("test").await;
}

/// A scheduler for `kernel` with one schedule, "beat", and no run due yet.
fn beat_scheduler(kernel: &Booted, runs: &Arc<Runs>, helper: &Arc<Helper>) -> Arc<Scheduler> {
    let clock = TestClock::at("2026-12-06T12:00:30Z");
    Scheduler::start(
        runner(kernel, runs, helper, clock as Arc<dyn Clock>),
        Loaded {
            schedules: vec![manifest("beat", "", "")],
            refused: vec![],
        },
    )
}

/// The record for `schedule` once `state.json` notes no session.
async fn reclaimed(kernel: &Booted, schedule: &str) -> LastRun {
    wait_for("the notes cleared", || {
        load_state(&state_path(&kernel.paths)).held.is_empty()
    })
    .await;
    load_state(&state_path(&kernel.paths)).schedules[schedule].clone()
}

/// #438 review blocker: a close that fails keeps the session's note, and
/// the next start tries again. Here the shutdown's give-back closes after
/// the session store stopped: the run is recorded with the failed close
/// and stays noted; the next start (a new `andromedad` on the same volume)
/// closes the session and only then forgets the note.
#[tokio::test]
async fn a_close_that_fails_keeps_the_note_for_the_next_start() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Stuck);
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
    come(&scheduler, &clock, "2026-12-06T12:01:00Z").await;
    wait_for("the spawn", || helper.spawned().len() == 1).await;
    let session = runs.issued.lock().unwrap()[0].0;
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    scheduler.stop(Duration::from_secs(2)).await;
    let last = scheduler.status()[0].last.clone().unwrap();
    assert!(
        last.detail
            .as_deref()
            .unwrap()
            .contains("its session could not be closed"),
        "{last:?}"
    );
    assert!(
        load_state(&state_path(&paths)).held.contains_key(&session),
        "a failed close keeps the note"
    );

    let kernel = f.boot().await.unwrap();
    assert!(view(&kernel, session).await.closed.is_none(), "still open");
    let again = beat_scheduler(
        &kernel,
        &Arc::new(Runs::default()),
        &Helper::new(Script::Exit(0)),
    );
    let last = reclaimed(&kernel, "beat").await;
    assert_eq!(last.outcome, Outcome::Killed, "{last:?}");
    assert!(
        last.detail
            .as_deref()
            .unwrap()
            .contains("closed at this start"),
        "{last:?}"
    );
    assert!(view(&kernel, session).await.closed.is_some(), "closed now");
    again.stop(Duration::from_secs(5)).await;
    kernel.stop("test").await;
}

/// #438 review blocker, a run's own end: a run that ends (here at its wall
/// time) after the session store stopped cannot close its session. It is
/// recorded saying so, its note stays, and the next start closes it.
#[tokio::test]
async fn a_run_that_cannot_close_its_session_keeps_the_note() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let runs = Arc::new(Runs::default());
    let helper = Helper::new(Script::Hang);
    let clock = TestClock::at("2026-12-06T12:00:30Z");
    let scheduler = Scheduler::start(
        runner(
            &kernel,
            &runs,
            &helper,
            Arc::clone(&clock) as Arc<dyn Clock>,
        ),
        Loaded {
            schedules: vec![manifest("beat", "", "[budget]\nwall_seconds = 1\n")],
            refused: vec![],
        },
    );
    come(&scheduler, &clock, "2026-12-06T12:01:00Z").await;
    wait_for("the spawn", || helper.spawned().len() == 1).await;
    let session = runs.issued.lock().unwrap()[0].0;
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    let last = last_due(&scheduler, "2026-12-06T12:01:00Z").await;
    assert_eq!(last.outcome, Outcome::Killed, "{last:?}");
    assert!(
        last.detail
            .as_deref()
            .unwrap()
            .contains("its session could not be closed"),
        "{last:?}"
    );
    wait_for("the record on disk", || {
        load_state(&state_path(&paths))
            .schedules
            .contains_key("beat")
    })
    .await;
    assert!(
        load_state(&state_path(&paths)).held.contains_key(&session),
        "the note stays"
    );
    scheduler.stop(Duration::from_secs(5)).await;

    let kernel = f.boot().await.unwrap();
    let again = beat_scheduler(
        &kernel,
        &Arc::new(Runs::default()),
        &Helper::new(Script::Exit(0)),
    );
    let last = reclaimed(&kernel, "beat").await;
    assert!(
        last.detail
            .as_deref()
            .unwrap()
            .contains("closed at this start"),
        "{last:?}"
    );
    assert!(view(&kernel, session).await.closed.is_some());
    again.stop(Duration::from_secs(5)).await;
    kernel.stop("test").await;
}

/// #438 review: a start records only what it knows. A noted session found
/// already closed had ended before (the give-back closed it, or the run
/// did), its record lost: `unknown`, with the session's own close message,
/// not "abandoned". One that is gone is `unknown` too. Both notes go.
#[tokio::test]
async fn a_session_found_closed_or_gone_is_recorded_as_unknown() {
    use andromeda_runtime::sessions::CreateSession;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let sessions = kernel.session_service.clone().unwrap();
    let created = sessions
        .create(
            Principal::Harness,
            CreateSession {
                origin: SessionOrigin::Heartbeat,
                requested_mode: None,
                client_ref: None,
            },
            Utc::now(),
        )
        .await
        .unwrap();
    let SessionView::Full(view) = created.view else {
        panic!("corrupt");
    };
    let closed = view.id;
    sessions
        .close(
            Principal::Kernel,
            closed,
            Some("scheduled run of beat: Ran".into()),
            Utc::now(),
        )
        .await
        .unwrap();
    let gone = SessionId::new();
    let path = state_path(&kernel.paths);
    let noted = |schedule: &str| HeldSession {
        schedule: schedule.into(),
        due: t("2026-12-06T12:01:00Z"),
        at: t("2026-12-06T12:01:01Z"),
    };
    let state = State {
        held: [(closed, noted("beat")), (gone, noted("other"))].into(),
        ..State::default()
    };
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    save_state(&path, &state).unwrap();

    let scheduler = beat_scheduler(
        &kernel,
        &Arc::new(Runs::default()),
        &Helper::new(Script::Exit(0)),
    );
    let last = reclaimed(&kernel, "beat").await;
    assert_eq!(last.outcome, Outcome::Unknown, "{last:?}");
    assert_eq!(last.session, Some(closed));
    let detail = last.detail.unwrap();
    assert!(
        detail.contains("closed before andromedad last stopped"),
        "{detail}"
    );
    assert!(
        detail.contains("the session says: scheduled run of beat: Ran"),
        "{detail}"
    );
    assert!(!detail.contains("abandoned"), "{detail}");
    let other = load_state(&path).schedules["other"].clone();
    assert_eq!(other.outcome, Outcome::Unknown, "{other:?}");
    assert!(other.detail.unwrap().contains("its session is gone"));
    scheduler.stop(Duration::from_secs(5)).await;
    kernel.stop("test").await;
}

/// #438 review: a run whose session `state.json` cannot note does not go
/// on. With a directory where the atomic write puts its temporary file,
/// the run fails: nothing is spawned, no token is issued, and its session
/// is closed.
#[tokio::test]
async fn a_run_whose_session_cannot_be_noted_never_runs() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    born(&kernel);
    let tmp = state_path(&kernel.paths).with_file_name(".state.json.tmp");
    fs::create_dir_all(&tmp).unwrap();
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
    come(&scheduler, &clock, "2026-12-06T12:01:00Z").await;
    let last = last_due(&scheduler, "2026-12-06T12:01:00Z").await;
    assert_eq!(last.outcome, Outcome::Failed, "{last:?}");
    assert!(
        last.detail
            .as_deref()
            .unwrap()
            .contains("could not be noted"),
        "{last:?}"
    );
    assert!(helper.spawned().is_empty(), "nothing spawned");
    assert!(runs.tokens().is_empty(), "no token");
    assert!(view(&kernel, last.session.unwrap()).await.closed.is_some());
    scheduler.stop(Duration::from_secs(5)).await;
    kernel.stop("test").await;
}

/// #438 review: a `state.json` that cannot be read is moved aside at the
/// start, not replaced, so what it notes is kept for a person.
#[tokio::test]
async fn an_unreadable_state_is_moved_aside_at_the_start() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let path = state_path(&kernel.paths);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "{ not json").unwrap();
    let scheduler = beat_scheduler(
        &kernel,
        &Arc::new(Runs::default()),
        &Helper::new(Script::Exit(0)),
    );
    let aside: Vec<PathBuf> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("state.json.unreadable-")
        })
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert_eq!(fs::read_to_string(&aside[0]).unwrap(), "{ not json");
    assert!(!path.exists(), "nothing written over it");
    scheduler.stop(Duration::from_secs(5)).await;
    kernel.stop("test").await;
}

/// A new generation with `files` (paths under `harness/`) made current.
fn write_generation_files(home: &Path, n: u64, files: &[(&str, &str)]) -> Vec<PathBuf> {
    use andromeda_core::{ChangeId, GenerationId};
    use andromeda_harness::store::{
        Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source,
    };
    let g = |n| GenerationId::new(n).unwrap();
    let store = GenerationStore::open(&home.join("generations")).unwrap();
    let mut objects = Vec::new();
    let mut entries = Vec::new();
    for (path, content) in files {
        let sha256 = store.objects().put(content.as_bytes()).unwrap();
        objects.push(store.objects().path(&sha256));
        entries.push(Entry {
            domain: Domain::Andromeda,
            path: (*path).into(),
            op: EntryOp::Put {
                sha256,
                mode: 0o644,
                size: content.len() as u64,
            },
        });
    }
    let lock = store.lock().unwrap();
    let manifest = Manifest {
        generation: g(n),
        factory_digest: store.manifest(g(1)).unwrap().factory_digest,
        entries,
    };
    let meta = Meta {
        generation: g(n),
        parent: Some(g(n - 1)),
        created_at: Utc::now(),
        source: Source::Change {
            change: ChangeId::new(),
        },
        proposer: "harness".into(),
        session: None,
        tainted: false,
        classification: None,
        title: format!("generation {n}"),
        verify: None,
        factory_conflicts: Vec::new(),
        marked_good_at: None,
    };
    store.write(&lock, &manifest, &meta).unwrap();
    store.set_current(&lock, g(n)).unwrap();
    objects
}

/// Step 14 wired as `serve` wires it (#325 review minors 4, 5): the
/// generation's `harness/schedules/`, read at the start (one that does not
/// parse refused, the failure injected here), runs with a real `heartbeat`
/// token from steps 10–11 bound to its session; an emergency stop mid-run,
/// through the hooks step 13 installed, revokes that token at once; the
/// shutdown ends the run and closes its session.
#[tokio::test]
async fn step_14_runs_the_generations_schedules_with_real_tokens() {
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    write_generation_files(
        &f.home(),
        2,
        &[
            ("schedules/bad.toml", "this is not toml ["),
            (
                "schedules/beat.toml",
                "schema = 1\nname = \"beat\"\nevery = \"1m\"\n\
                 [action]\nkind = \"lisa_heartbeat\"\n[budget]\nwall_seconds = 600\n",
            ),
        ],
    );
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = Arc::new(Preflight(None));
    born(&kernel);
    // Step 13 first: its supervisor's start installs the stop's hooks.
    let services = Helper::new(Script::Hang);
    kernel.start_services_with(Some(Arc::clone(&services) as Arc<dyn Launch>));
    assert!(kernel.supervisor.is_some());
    let helper = Helper::new(Script::Hang);
    let clock = TestClock::at("2026-12-06T12:00:30Z");
    kernel.start_scheduler_with(
        Arc::clone(&helper) as Arc<dyn Launch>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let scheduler = kernel.scheduler.clone().expect("step 14 ran");
    let refused: Vec<String> = scheduler.refused().into_iter().map(|(f, _)| f).collect();
    assert_eq!(refused, ["harness/schedules/bad.toml"]);
    assert_eq!(scheduler.status()[0].name, "beat");

    come(&scheduler, &clock, "2026-12-06T12:01:00Z").await;
    wait_for("the run", || helper.spawned().len() == 1).await;
    let spawn = helper.spawned()[0].clone();
    assert_eq!(spawn.label, "schedule:beat");
    let tokens = &kernel.model_gateway.tokens;
    let token = spawn.env["ANTHROPIC_API_KEY"].clone();
    let live = tokens.verify(token.as_bytes(), Utc::now()).unwrap();
    assert_eq!(live.label, andromeda_gateway::TokenLabel::Heartbeat);
    let session: SessionId = spawn.env["ANDROMEDA_SESSION"].parse().unwrap();
    assert_eq!(
        kernel.model_gateway.lisa.run_session(live.id),
        Some(session)
    );

    kernel.emergency.set_hook_timeout(Duration::from_secs(5));
    let _ = kernel
        .emergency
        .stop(Principal::Operator, Some("test".into()), Utc::now())
        .await;
    assert!(
        tokens.verify(token.as_bytes(), Utc::now()).is_none(),
        "the stop revoked the run's token"
    );

    scheduler
        .stop(andromeda_daemon::boot::SCHEDULER_SHUTDOWN)
        .await;
    let last = scheduler.status()[0].last.clone().unwrap();
    assert_eq!(last.session, Some(session));
    assert!(view(&kernel, session).await.closed.is_some());
    assert_eq!(kernel.model_gateway.lisa.run_session(live.id), None);
    kernel.stop("test").await;
}

/// T04 §4.3 step 13 (#325 review, #315 re-review): when step 13 started no
/// supervisor, its start installed none of the stop's hooks, so no
/// schedule runs: no run token is issued that a stop could not revoke.
#[tokio::test]
async fn no_schedule_runs_without_step_13s_supervisor() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    kernel.start_services_with(None);
    assert!(kernel.supervisor.is_none());
    kernel.start_scheduler_with(
        Helper::new(Script::Exit(0)) as Arc<dyn Launch>,
        Arc::new(SystemClock),
    );
    assert!(kernel.scheduler.is_none(), "step 14 ran without step 13");
    kernel.stop("test").await;
}

/// A record's write keeps its turn when the task awaiting it is aborted
/// (a reload aborts the waiting tasks, which record `missed` and
/// `skipped`): the next write waits until the first is done, so the two
/// never write the state file at once.
#[tokio::test]
async fn an_aborted_record_still_writes_alone() {
    use andromeda_daemon::scheduler::write_alone;
    let writes = Arc::new(tokio::sync::Mutex::new(()));
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let (started, mut writing) = tokio::sync::mpsc::unbounded_channel::<()>();
    let turn = Arc::clone(&writes).lock_owned().await;
    let task = tokio::spawn(write_alone(turn, move || {
        let _ = started.send(());
        let _ = wait.recv();
    }));
    writing.recv().await.expect("the write started");
    task.abort();
    let _ = task.await;
    assert!(
        writes.try_lock().is_err(),
        "the aborted write still holds the turn"
    );
    release.send(()).unwrap();
    let _next = tokio::time::timeout(Duration::from_secs(5), writes.lock())
        .await
        .expect("the turn comes back once the write is done");
}
