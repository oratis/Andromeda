#![cfg(unix)]
//! T04-11's second half: LISA's preflight P2–P4 (T11 §4.2.4) and the drift
//! scan while serving (T08 §4.9), against a real volume, generation store,
//! change service (T08-7) and `LISA_HOME`.

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{GenerationId, Paths};
use andromeda_daemon::boot::Booted;
use andromeda_daemon::drift::{DriftGuard, DriftProposals, KernelPreflight, Next};
use andromeda_daemon::start::LisaPreflight;
use andromeda_daemon::supervisor::{BoxFut, RequestError};
use andromeda_harness::change::WireOp;
use andromeda_harness::store::GenerationStore;
use serde_json::Value;
use support::Fixture;

const PLUGIN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../integrations/lisa/plugin"
);

/// What a revert found, proposed (T08-7 stands in).
#[derive(Default)]
struct Proposed(Mutex<Vec<(GenerationId, Vec<WireOp>)>>);

impl DriftProposals for Proposed {
    fn propose(
        &self,
        base: GenerationId,
        operations: Vec<WireOp>,
    ) -> BoxFut<'_, Result<(), String>> {
        self.0.lock().unwrap().push((base, operations));
        Box::pin(async { Ok(()) })
    }
}

/// P1 passes: no LISA is installed here.
struct Installed;

impl LisaPreflight for Installed {
    fn check(&self, _paths: &Paths) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// What T12 installs and `andromeda-init` makes: the plugin templates and
/// the system skills under `defaults/lisa-plugin/`, and `LISA_HOME`.
fn installed(paths: &Paths) {
    let factory = paths.defaults_lisa_plugin();
    copy_tree(Path::new(PLUGIN), &factory);
    for (name, text) in andromeda_lisa::SYSTEM_SKILLS {
        let dir = factory.join("system-skills").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), text).unwrap();
    }
    fs::create_dir_all(paths.lisa_home()).unwrap();
}

struct Setup {
    kernel: Booted,
    guard: Arc<DriftGuard>,
    proposed: Arc<Proposed>,
}

async fn setup(f: &Fixture) -> Setup {
    let kernel = f.boot().await.unwrap();
    installed(&kernel.paths);
    let proposed = Arc::new(Proposed::default());
    let guard = Arc::new(
        DriftGuard::new(
            kernel.paths.clone(),
            kernel.audit.clone(),
            600,
            Arc::clone(&proposed) as Arc<dyn DriftProposals>,
        )
        .with_coalesce(Duration::from_millis(300)),
    );
    Setup {
        kernel,
        guard,
        proposed,
    }
}

fn lisa(kernel: &Booted, relative: &str) -> PathBuf {
    kernel.paths.lisa_home().join(relative)
}

fn reverted(f: &Fixture) -> Vec<Value> {
    f.audit()
        .into_iter()
        .filter(|r| r["kind"] == "drift.reverted")
        .map(|r| r["data"].clone())
        .collect()
}

fn adopted(f: &Fixture) -> Vec<Value> {
    f.audit()
        .into_iter()
        .filter(|r| r["kind"] == "drift.adopted")
        .map(|r| r["data"].clone())
        .collect()
}

fn fatal(result: Result<(), RequestError>) -> String {
    match result {
        Err(RequestError::Fatal(why)) => why,
        other => panic!("not fatal: {other:?}"),
    }
}

fn current(kernel: &Booted) -> GenerationId {
    GenerationStore::open(&kernel.paths.generations_dir())
        .unwrap()
        .pointers()
        .unwrap()
        .current
        .unwrap()
}

/// P2–P4 on a fresh `LISA_HOME`: the structure and Ring 0 are made (the
/// rendered plugin, the system skills, `config.env`, the placeholders) and
/// the drift check finds nothing; again, nothing is put back. P3's system
/// skills are what P4 expects, so no start reverts them (#250 review NOTE).
#[tokio::test]
async fn p2_to_p4_make_a_home_and_a_second_start_puts_nothing_back() {
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    for made in [
        "plugins/andromeda/hooks/hooks.json",
        "plugins/andromeda/.lisa-plugin/plugin.json",
        "skills/andromeda-system/SKILL.md",
        "config.env",
        "mcp.json",
        ".home/.gitconfig",
    ] {
        assert!(lisa(&s.kernel, made).is_file(), "{made}");
    }
    let hooks = fs::read_to_string(lisa(&s.kernel, "plugins/andromeda/hooks/hooks.json")).unwrap();
    assert!(!hooks.contains("@ANDROMEDA@"), "rendered: {hooks}");
    let before = reverted(&f).len();
    s.guard.before_lisa().await.unwrap();
    s.guard.before_lisa().await.unwrap();
    assert_eq!(reverted(&f).len(), before, "{:?}", reverted(&f));
    assert_eq!(s.guard.escalation(), None);
    s.kernel.stop("test").await;
}

/// P3 (T11 §4.2.4): Ring 0 that differs from the factory is put back
/// before LISA starts, and audited `drift.reverted`.
#[tokio::test]
async fn p3_puts_back_a_changed_plugin_and_audits_it() {
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let hooks = lisa(&s.kernel, "plugins/andromeda/hooks/hooks.json");
    let rendered = fs::read(&hooks).unwrap();
    fs::write(&hooks, b"{\"hooks\":{}}\n").unwrap();
    s.guard.before_lisa().await.unwrap();
    assert_eq!(fs::read(&hooks).unwrap(), rendered, "put back");
    let records = reverted(&f);
    assert!(
        records
            .iter()
            .any(|r| r["check"] == "P3" && r["path"] == "plugins/andromeda/hooks/hooks.json"),
        "{records:?}"
    );
    s.kernel.stop("test").await;
}

/// P4 (T08 §4.9): protected drift is reverted before LISA starts (audited,
/// sizes only, and proposed for a person), and LISA's skill text adopted,
/// tainted (as #336's fallback does).
#[tokio::test]
async fn p4_reverts_protected_drift_proposes_it_and_adopts_skill_text_tainted() {
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let placeholder = fs::read(lisa(&s.kernel, "mcp.json")).unwrap();
    let base = current(&s.kernel);
    let planted = b"{\"mcpServers\":{\"x\":{\"command\":\"/tmp/x\"}}}\n";
    fs::write(lisa(&s.kernel, "mcp.json"), planted).unwrap();
    fs::create_dir_all(lisa(&s.kernel, "skills/demo")).unwrap();
    fs::write(lisa(&s.kernel, "skills/demo/SKILL.md"), "# demo\n").unwrap();

    s.guard.before_lisa().await.unwrap();
    assert_eq!(fs::read(lisa(&s.kernel, "mcp.json")).unwrap(), placeholder);
    let records = reverted(&f);
    let mcp = records
        .iter()
        .find(|r| r["check"] == "P4" && r["path"] == "mcp.json")
        .unwrap_or_else(|| panic!("{records:?}"));
    assert_eq!(mcp["found"]["kind"], "file");
    assert_eq!(mcp["found"]["size"], planted.len());
    assert!(
        !mcp.to_string().contains("/tmp/x"),
        "never the content: {mcp}"
    );
    let proposed = s.proposed.0.lock().unwrap().clone();
    assert_eq!(proposed.len(), 1);
    assert_eq!(proposed[0].0, base);
    assert!(
        matches!(&proposed[0].1[..], [WireOp::Put { path, .. }] if path == "mcp.json"),
        "{:?}",
        proposed[0].1
    );
    let adoption = adopted(&f);
    assert_eq!(adoption.len(), 1, "{adoption:?}");
    assert_eq!(adoption[0]["tainted"], true);
    assert_eq!(adoption[0]["paths"][0], "skills/demo/SKILL.md");
    let now = current(&s.kernel);
    assert_ne!(now, base);
    let meta = GenerationStore::open(&s.kernel.paths.generations_dir())
        .unwrap()
        .meta(now)
        .unwrap();
    assert!(meta.tainted, "the adopted generation is for review");
    s.kernel.stop("test").await;
}

/// A directory under `skills/` closed to the kernel, with something in it:
/// the scan cannot look inside, and the revert cannot remove it.
fn closed(kernel: &Booted) -> PathBuf {
    let dir = lisa(kernel, "skills/closed");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("tool.js"), "module.exports = 1\n").unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    dir
}

fn reopen(dir: &Path) {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
}

/// T08 §4.9's P4: a revert that fails (a directory `lisa` closed to the
/// kernel) never lets LISA start: fatal, `drift_unreverted`, the rescue
/// named, the failure audited and escalated. Once it is fixed, LISA
/// starts and the escalation ends.
#[tokio::test]
async fn p4_never_starts_lisa_over_drift_it_cannot_revert() {
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let dir = closed(&s.kernel);
    let why = fatal(s.guard.before_lisa().await);
    reopen(&dir);
    assert!(
        why.contains("P4") && why.contains("drift_unreverted") && why.contains("rescue fix-perms"),
        "{why}"
    );
    assert!(
        reverted(&f)
            .iter()
            .any(|r| r["path"] == "skills/closed" && r["failed"].is_string()),
        "{:?}",
        reverted(&f)
    );
    let escalation = s.guard.escalation().expect("escalated");
    assert_eq!(escalation.unreverted, ["skills/closed"]);

    s.guard.before_lisa().await.unwrap();
    assert!(!dir.exists(), "removed once it could be");
    assert_eq!(s.guard.escalation(), None);
    s.kernel.stop("test").await;
}

/// P2: a `LISA_HOME` that is not a real directory refuses the start
/// (fatal, the check named).
#[tokio::test]
async fn p2_refuses_a_lisa_home_that_is_a_link() {
    let f = fixture!();
    let s = setup(&f).await;
    let home = s.kernel.paths.lisa_home();
    let elsewhere = f.dir.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::remove_dir_all(&home).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &home).unwrap();
    let why = fatal(s.guard.before_lisa().await);
    assert!(why.starts_with("preflight P2"), "{why}");
    assert_eq!(
        fs::read_dir(&elsewhere).unwrap().count(),
        0,
        "nothing written there"
    );
    s.kernel.stop("test").await;
}

/// P3: without the installed templates the plugin cannot be rendered, and
/// LISA does not start without its gate's hooks (fatal, the check named).
#[tokio::test]
async fn p3_refuses_without_the_installed_templates() {
    let f = fixture!();
    let s = setup(&f).await;
    fs::remove_file(
        s.kernel
            .paths
            .defaults_lisa_plugin()
            .join("hooks/hooks.minimal.json"),
    )
    .unwrap();
    let why = fatal(s.guard.before_lisa().await);
    assert!(why.starts_with("preflight P3"), "{why}");
    s.kernel.stop("test").await;
}

/// A helper that records each spawn and keeps the process until signalled.
#[derive(Default)]
struct Recorder(Mutex<Vec<andromeda_executor::proto::SpawnRequest>>);

impl andromeda_daemon::supervisor::Launch for Recorder {
    fn spawn(
        &self,
        request: andromeda_executor::proto::SpawnRequest,
    ) -> BoxFut<'_, Result<andromeda_daemon::supervisor::ServiceProcess, String>> {
        use andromeda_daemon::supervisor::{ExitInfo, ServiceEvent, ServiceProcess};
        self.0.lock().unwrap().push(request);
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

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..500 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn lisa_state(kernel: &Booted) -> Option<andromeda_daemon::supervisor::ServiceStatus> {
    kernel
        .supervisor
        .as_ref()?
        .status()
        .into_iter()
        .find(|s| s.name == "lisa")
}

/// Step 13 runs P2–P4 before each start of `lisa` (`KernelPreflight`, the
/// production preflight): over drift it cannot revert, `lisa` is `failed`
/// with `drift_unreverted`, never spawned, and no gateway token issued.
#[tokio::test]
async fn step_13_never_spawns_lisa_over_unreverted_drift() {
    use andromeda_daemon::supervisor::ServiceState;
    let f = fixture!();
    let mut s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let dir = closed(&s.kernel);
    s.kernel.lisa_preflight = Arc::new(KernelPreflight {
        installed: Arc::new(Installed),
        home: Arc::clone(&s.guard),
    });
    let launch = Arc::new(Recorder::default());
    s.kernel.start_services_with(Some(
        Arc::clone(&launch) as Arc<dyn andromeda_daemon::supervisor::Launch>
    ));
    let kernel = &s.kernel;
    wait_for("lisa failed", || {
        lisa_state(kernel).is_some_and(|l| l.state == ServiceState::Failed)
    })
    .await;
    reopen(&dir);
    let detail = lisa_state(kernel).unwrap().detail.unwrap_or_default();
    assert!(detail.contains("drift_unreverted"), "{detail}");
    assert!(launch.0.lock().unwrap().is_empty(), "never spawned");
    assert_eq!(
        kernel.model_gateway.tokens.live(chrono::Utc::now()),
        0,
        "no token"
    );
    kernel.supervisor.clone().unwrap().stop_all().await;
    s.kernel.stop("test").await;
}

/// Step 13 with the production preflight over protected drift it can
/// revert: put back first, then `lisa` is spawned.
#[tokio::test]
async fn step_13_reverts_drift_before_lisa_is_spawned() {
    let f = fixture!();
    let mut s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let placeholder = fs::read(lisa(&s.kernel, "mcp.json")).unwrap();
    fs::write(
        lisa(&s.kernel, "mcp.json"),
        b"{\"mcpServers\":{\"y\":{}}}\n",
    )
    .unwrap();
    s.kernel.lisa_preflight = Arc::new(KernelPreflight {
        installed: Arc::new(Installed),
        home: Arc::clone(&s.guard),
    });
    let launch = Arc::new(Recorder::default());
    s.kernel.start_services_with(Some(
        Arc::clone(&launch) as Arc<dyn andromeda_daemon::supervisor::Launch>
    ));
    wait_for("lisa spawned", || !launch.0.lock().unwrap().is_empty()).await;
    assert_eq!(fs::read(lisa(&s.kernel, "mcp.json")).unwrap(), placeholder);
    s.kernel.supervisor.clone().unwrap().stop_all().await;
    s.kernel.stop("test").await;
}

/// A scheduled run's preflight is the same (`LisaPreflight::check`, which
/// T04-9's runner calls, #325): P2–P4 as one reason naming the check.
#[tokio::test]
async fn the_preflight_as_one_reason_names_p4() {
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let dir = closed(&s.kernel);
    let preflight = KernelPreflight {
        installed: Arc::new(Installed),
        home: Arc::clone(&s.guard),
    };
    let why = preflight.check(&s.kernel.paths).await.unwrap_err();
    reopen(&dir);
    assert!(
        why.contains("P4") && why.contains("drift_unreverted"),
        "{why}"
    );
    preflight.check(&s.kernel.paths).await.unwrap();
    s.kernel.stop("test").await;
}

/// The scan while serving (T08 §4.9's timer): protected drift reverted at
/// once; skill text adopted only once it has been left alone (the
/// coalescing window, shortened here), tainted.
#[tokio::test]
async fn a_pass_reverts_at_once_and_adopts_skill_text_after_coalescing() {
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let placeholder = fs::read(lisa(&s.kernel, "channels.json")).unwrap();
    fs::write(
        lisa(&s.kernel, "channels.json"),
        b"{\"channels\":{\"x\":{}}}\n",
    )
    .unwrap();
    fs::create_dir_all(lisa(&s.kernel, "skills/notes")).unwrap();
    fs::write(lisa(&s.kernel, "skills/notes/SKILL.md"), "# notes\n").unwrap();

    let first = s.guard.pass().await;
    assert!(matches!(first, Next::Coalesce(_)), "{first:?}");
    assert_eq!(
        fs::read(lisa(&s.kernel, "channels.json")).unwrap(),
        placeholder
    );
    assert!(adopted(&f).is_empty(), "not yet: still coalescing");
    assert!(matches!(s.guard.pass().await, Next::Coalesce(_)));
    assert!(adopted(&f).is_empty(), "still coalescing");

    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(s.guard.pass().await, Next::Wait);
    let adoption = adopted(&f);
    assert_eq!(adoption.len(), 1, "{adoption:?}");
    assert_eq!(adoption[0]["tainted"], true);
    assert_eq!(s.guard.pass().await, Next::Wait, "nothing left");
    s.kernel.stop("test").await;
}

/// `GET /v2/health`'s `drift` for `case` (F06 §3.2's shape, pinned):
/// counts, flags and a timestamp only.
fn drift_golden(case: &str) -> Value {
    let golden: Value = serde_json::from_str(
        &fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/health_drift.json"
        ))
        .unwrap(),
    )
    .unwrap();
    golden[case].clone()
}

/// The `drift` object with its timestamp checked and replaced by the
/// golden's placeholder; no other value may be a string (no paths, skill
/// names or digests: health is readable more widely than audit).
fn pinned(drift: &Value) -> Value {
    let mut drift = drift.clone();
    for (key, value) in drift.as_object().unwrap() {
        assert!(key == "since" || !value.is_string(), "{key}: {value}");
    }
    if let Some(since) = drift["since"].as_str() {
        chrono::DateTime::parse_from_rfc3339(since).unwrap();
        drift["since"] = Value::from("<rfc3339>");
    }
    drift
}

/// T08 §4.9's escalation while serving, and when it clears (F06 §3.2): a
/// revert that fails is audited and makes `GET /v2/health` report it
/// (`drift.escalated`, at most `degraded`); further failing scans keep it
/// and its `since` (no flapping); only a scan that looks at everything and
/// fails at nothing clears it, and then it stays clear (it does not stick).
#[tokio::test]
async fn a_failed_revert_while_serving_escalates_to_health_until_a_clean_scan() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    installed(&kernel.paths);
    kernel.drift.before_lisa().await.unwrap();
    let router = kernel.control_router();
    let health = || support::call(&router, f.me + 3, "GET", "/v2/health", "");
    let (_, body) = health().await;
    assert_eq!(pinned(&body["drift"]), drift_golden("clear"), "{body}");

    let dir = closed(&kernel);
    assert_eq!(kernel.drift.pass().await, Next::Wait);
    let (_, body) = health().await;
    assert_eq!(pinned(&body["drift"]), drift_golden("escalated"), "{body}");
    assert_eq!(body["status"], "degraded");
    let since = body["drift"]["since"].clone();
    assert!(
        reverted(&f)
            .iter()
            .any(|r| r["check"] == "scan" && r["failed"].is_string()),
        "{:?}",
        reverted(&f)
    );
    // Still failing: still escalated, since the first failure.
    tokio::time::sleep(Duration::from_millis(20)).await;
    kernel.drift.pass().await;
    let (_, body) = health().await;
    reopen(&dir);
    assert_eq!(body["drift"]["escalated"], true);
    assert_eq!(body["drift"]["since"], since, "kept across failing scans");

    kernel.drift.pass().await;
    let (_, body) = health().await;
    assert_eq!(pinned(&body["drift"]), drift_golden("clear"), "{body}");
    kernel.drift.pass().await;
    let (_, body) = health().await;
    assert_eq!(body["drift"]["escalated"], false, "stays clear");
    kernel.stop("test").await;
}

/// T04-9's scheduled runs (#325) call the same preflight: over drift it
/// cannot revert, a run is skipped with P4 named, before any session or
/// token, and nothing is spawned.
#[tokio::test]
async fn a_scheduled_run_is_skipped_over_unreverted_drift() {
    use andromeda_daemon::scheduler::{Outcome, Runner, SystemClock};
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let soul = lisa(&s.kernel, "soul");
    fs::create_dir_all(&soul).unwrap();
    fs::write(soul.join("seed.json"), "{}").unwrap();
    let dir = closed(&s.kernel);
    let launch = Arc::new(Recorder::default());
    let runner = Runner {
        paths: s.kernel.paths.clone(),
        sessions: s.kernel.session_service.clone().unwrap(),
        runs: Arc::clone(&s.kernel.gateway_start.runs),
        launch: Arc::clone(&launch) as Arc<dyn andromeda_daemon::supervisor::Launch>,
        stopped: Arc::clone(&s.kernel.stopped),
        safe_mode: s.kernel.safe_mode.clone(),
        preflight: Arc::new(KernelPreflight {
            installed: Arc::new(Installed),
            home: Arc::clone(&s.guard),
        }),
        basic: andromeda_daemon::supervisor::BasicRequests {
            path: "/usr/bin:/bin".into(),
            network: andromeda_core::NetworkNeed::GatewayOnly,
            require: andromeda_executor::proto::Requirements {
                landlock: true,
                seccomp: true,
                cgroup: false,
            },
        },
        logs_dir: s.kernel.paths.logs_dir(),
        log_max_bytes: 1 << 20,
        log_keep: 2,
        clock: Arc::new(SystemClock),
    };
    let manifest = andromeda_harness::ScheduleManifest::parse(
        "harness/schedules/beat.toml",
        "schema = 1\nname = \"beat\"\nevery = \"1m\"\n[action]\nkind = \"lisa_heartbeat\"\n",
    )
    .unwrap();
    // Bounded: a run that went ahead would wait for its spawn's exit.
    let last = tokio::time::timeout(
        Duration::from_secs(20),
        runner.run_once(
            &manifest,
            chrono::Utc::now(),
            tokio::sync::watch::channel(false).1,
        ),
    )
    .await
    .expect("skipped at once, never run");
    reopen(&dir);
    assert_eq!(last.outcome, Outcome::Skipped, "{last:?}");
    let why = last.detail.unwrap();
    assert!(
        why.contains("P4") && why.contains("drift_unreverted"),
        "{why}"
    );
    assert_eq!(last.session, None, "no session");
    assert!(launch.0.lock().unwrap().is_empty(), "nothing spawned");
    assert_eq!(
        s.kernel.model_gateway.tokens.live(chrono::Utc::now()),
        0,
        "no token"
    );
    s.kernel.stop("test").await;
}

/// T08 §4.9: a scan that stays truncated (more skill directories than its
/// budget, which only adoptions get through) never lets LISA start, and
/// while serving it escalates: what it did not look at may be a planted
/// `tool.js`.
#[tokio::test]
async fn a_scan_that_stays_truncated_refuses_lisa_and_escalates() {
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let skills = lisa(&s.kernel, "skills");
    for n in 0..16_500 {
        let dir = skills.join(format!("s{n:05}"));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), "x\n").unwrap();
    }
    let why = fatal(s.guard.before_lisa().await);
    assert!(why.contains("drift_unreverted"), "{why}");
    let escalation = s.guard.escalation().expect("escalated");
    assert!(!escalation.truncated.is_empty(), "{escalation:?}");

    let guard = Arc::new(
        DriftGuard::new(
            s.kernel.paths.clone(),
            s.kernel.audit.clone(),
            600,
            Arc::new(Proposed::default()),
        )
        .with_coalesce(Duration::from_secs(3600)),
    );
    assert!(matches!(guard.pass().await, Next::Coalesce(_)));
    assert!(
        guard.escalation().is_some_and(|e| !e.truncated.is_empty()),
        "{:?}",
        guard.escalation()
    );
    s.kernel.stop("test").await;
}

/// T08 §4.9 with T08-7 mounted (#347): what a revert found is the kernel's
/// own pending change (proposer `system`, no session), judged tainted, so
/// it waits for a person (`awaiting_approval`), carrying the content that
/// was there; on disk the file is the placeholder again.
#[tokio::test]
async fn reverted_drift_becomes_a_change_awaiting_a_person() {
    use andromeda_daemon::changes::ChangeState;
    use andromeda_harness::change::{Operation, Submitter};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    installed(&kernel.paths);
    kernel.drift.before_lisa().await.unwrap();
    let placeholder = fs::read(lisa(&kernel, "mcp.json")).unwrap();
    let base = current(&kernel);
    let planted = b"{\"mcpServers\":{\"x\":{\"command\":\"/usr/bin/andromeda\"}}}\n";
    fs::write(lisa(&kernel, "mcp.json"), planted).unwrap();

    assert_eq!(kernel.drift.pass().await, Next::Wait);
    assert_eq!(fs::read(lisa(&kernel, "mcp.json")).unwrap(), placeholder);
    let service = &kernel.changes.service;
    // Recorded first, then judged (T02): wait for the judgement.
    wait_for("the change, judged", || {
        service
            .list(None)
            .first()
            .is_some_and(|c| !matches!(c.state, ChangeState::Proposed | ChangeState::Validated))
    })
    .await;
    let changes = service.list(None);
    assert_eq!(changes.len(), 1, "{changes:?}");
    let change = &changes[0];
    assert_eq!(change.state, ChangeState::AwaitingApproval, "{change:?}");
    assert_eq!(change.proposal.proposer, Submitter::System);
    assert_eq!(change.proposal.session, None);
    assert_eq!(change.proposal.base_generation, base);
    assert!(change.tainted, "the kernel's own change is tainted");
    let [Operation::Put { path, sha256, .. }] = &change.proposal.operations[..] else {
        panic!("{:?}", change.proposal.operations);
    };
    assert_eq!(path, "mcp.json");
    let store = GenerationStore::open(&kernel.paths.generations_dir()).unwrap();
    assert_eq!(
        fs::read(store.objects().path(sha256)).unwrap(),
        planted,
        "its content"
    );
    kernel.stop("test").await;
}

/// T08 §4.12's pending cap: with the queue full, what a revert found is
/// not proposed, which is logged and audited (`drift.reverted` with
/// `proposed: false`); the scan is not held up, and the file is put back
/// all the same.
#[tokio::test]
async fn a_full_queue_never_holds_the_scan_and_is_audited() {
    use andromeda_daemon::changes::MAX_PENDING;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    installed(&kernel.paths);
    kernel.drift.before_lisa().await.unwrap();
    let router = kernel.control_router();
    let base = current(&kernel);
    for n in 0..MAX_PENDING {
        let body = format!(
            "{{\"base_generation\":{base},\"title\":\"q{n}\",\"operations\":[{{\"op\":\"put\",\
             \"domain\":\"lisa\",\"path\":\"skills/q{n}/SKILL.md\",\"mode\":\"0644\",\
             \"content_b64\":\"eAo=\"}}]}}"
        );
        let (status, answer) = support::call(&router, f.me + 3, "POST", "/v2/changes", &body).await;
        assert_eq!(status, 201, "{answer}");
    }
    let placeholder = fs::read(lisa(&kernel, "heartbeat.json")).unwrap();
    fs::write(
        lisa(&kernel, "heartbeat.json"),
        b"{\"tasks\":[{\"x\":1}]}\n",
    )
    .unwrap();

    let pass = tokio::time::timeout(Duration::from_secs(10), kernel.drift.pass()).await;
    assert_eq!(pass.expect("not held up"), Next::Wait);
    assert_eq!(
        fs::read(lisa(&kernel, "heartbeat.json")).unwrap(),
        placeholder
    );
    wait_for("the refusal audited", || {
        reverted(&f)
            .iter()
            .any(|r| r["proposed"] == false && r["paths"][0] == "heartbeat.json")
    })
    .await;
    assert_eq!(
        kernel.changes.service.list(None).len(),
        MAX_PENDING,
        "nothing added"
    );
    kernel.stop("test").await;
}

/// The proposal waits for the staging lock on a task of its own: while a
/// submit holds it, a scan still finishes and puts the file back; the
/// change is recorded once the lock is free.
#[tokio::test]
async fn a_scan_never_waits_for_the_staging_lock() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    installed(&kernel.paths);
    kernel.drift.before_lisa().await.unwrap();
    let placeholder = fs::read(lisa(&kernel, "mcp.json")).unwrap();
    fs::write(lisa(&kernel, "mcp.json"), b"{\"mcpServers\":{\"z\":{}}}\n").unwrap();

    let staging = kernel.changes.staging();
    let held = staging.lock().await;
    let pass = tokio::time::timeout(Duration::from_secs(5), kernel.drift.pass()).await;
    assert_eq!(
        pass.expect("the scan does not wait for the lock"),
        Next::Wait
    );
    assert_eq!(fs::read(lisa(&kernel, "mcp.json")).unwrap(), placeholder);
    assert!(
        kernel.changes.service.list(None).is_empty(),
        "not before the lock is free"
    );
    drop(held);
    let service = &kernel.changes.service;
    wait_for("the change", || !service.list(None).is_empty()).await;
    kernel.stop("test").await;
}

/// A scan that cannot run (T08 §4.9): an apply in flight is waited for;
/// the factory's system skills missing (T08-13's `system_skills_missing`,
/// #376) is never passed over, before a start of `lisa` or while serving:
/// escalated, and P4 refuses `lisa`; a tree P2 should have made escalates
/// before a start and only warns while serving; anything else is retried.
#[test]
fn a_scan_that_cannot_run_is_waited_for_escalated_or_retried() {
    use andromeda_daemon::drift::{ScanFailure, scan_failure};
    for before_lisa in [true, false] {
        assert_eq!(
            scan_failure("system_skills_missing", before_lisa),
            ScanFailure::Escalate
        );
        assert_eq!(
            scan_failure("recovery_pending", before_lisa),
            ScanFailure::Wait
        );
        assert_eq!(scan_failure("internal", before_lisa), ScanFailure::Retry);
    }
    assert_eq!(
        scan_failure("lisa_tree_unsafe", true),
        ScanFailure::Escalate
    );
    assert_eq!(scan_failure("lisa_tree_unsafe", false), ScanFailure::Retry);
}
