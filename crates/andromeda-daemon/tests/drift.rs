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
use serde_json::{Value, json};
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

    fn adopted(&self, _: GenerationId) -> BoxFut<'_, ()> {
        Box::pin(async {})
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
            Arc::clone(&kernel.context),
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
    // Proposed on a task of its own, based on the generation in force
    // once the round's adoption is made.
    wait_for("the proposal", || !s.proposed.0.lock().unwrap().is_empty()).await;
    let proposed = s.proposed.0.lock().unwrap().clone();
    assert_eq!(proposed.len(), 1);
    assert_eq!(proposed[0].0, current(&s.kernel));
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

/// T08 §4.6: an adoption makes a new generation, so a change that waited
/// on the one before is superseded, not left for a person to approve into a
/// `generation_conflict`. What the same round proposes is based on the
/// adopted one, and waits.
#[tokio::test]
async fn an_adoption_supersedes_the_changes_on_the_generation_before() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    installed(&kernel.paths);
    kernel.drift.before_lisa().await.unwrap();
    let base = current(&kernel);
    let body = json!({
        "base_generation": base,
        "title": "a skill",
        "operations": [{"op": "put", "domain": "lisa", "path": "skills/q/SKILL.md",
                        "mode": "0644", "content_b64": "eAo="}],
    });
    let router = kernel.control_router();
    let (status, answer) =
        support::call(&router, f.me + 3, "POST", "/v2/changes", &body.to_string()).await;
    assert_eq!(status, 201, "{answer}");
    let waiting = kernel.changes.service.list(None)[0].id;

    fs::create_dir_all(lisa(&kernel, "skills/demo")).unwrap();
    fs::write(lisa(&kernel, "skills/demo/SKILL.md"), "# demo\n").unwrap();
    fs::write(lisa(&kernel, "mcp.json"), b"{\"mcpServers\":{\"z\":{}}}\n").unwrap();
    kernel.drift.before_lisa().await.unwrap();
    let now = current(&kernel);
    assert_ne!(now, base, "adopted");
    let service = &kernel.changes.service;
    let state = || service.get(waiting).unwrap().state.as_str();
    wait_for("the older change to end", || state() == "superseded").await;
    let own = || service.list(None).into_iter().find(|r| r.id != waiting);
    wait_for("the round's own to wait", || {
        own().is_some_and(|r| r.state.as_str() == "awaiting_approval")
    })
    .await;
    assert_eq!(own().unwrap().proposal.base_generation, now);
    kernel.stop("test").await;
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

/// The `drift` object with its timestamps checked and replaced by the
/// golden's placeholder; no other value may be a string but the hold's
/// code, one of `drift::adoption_held`'s (no paths, skill names or
/// digests: health is readable more widely than audit).
fn pinned(drift: &Value) -> Value {
    use andromeda_daemon::drift::{CURRENT_UNVERIFIED, VERIFY_PENDING};
    let mut drift = drift.clone();
    for (key, value) in drift.as_object().unwrap() {
        assert!(
            [
                "since",
                "checked_at",
                "adoption_held",
                "adoption_held_since"
            ]
            .contains(&key.as_str())
                || !value.is_string(),
            "{key}: {value}"
        );
    }
    assert!(
        drift["adoption_held"].is_null()
            || [VERIFY_PENDING, CURRENT_UNVERIFIED]
                .contains(&drift["adoption_held"].as_str().unwrap()),
        "{drift}"
    );
    assert!(drift["interval_seconds"].is_u64(), "{drift}");
    for key in ["since", "checked_at", "adoption_held_since"] {
        if let Some(time) = drift[key].as_str() {
            chrono::DateTime::parse_from_rfc3339(time).unwrap();
            drift[key] = Value::from("<rfc3339>");
        }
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
            Arc::clone(&s.kernel.context),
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
/// `proposed: false`, and the proposal's own `change.refused`: two
/// records); the scan is not held up, and the file is put back all the
/// same.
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
    // Release item 53 (#484 review): the refused drift proposal is also a
    // `change.refused`, the kernel's, counted as tainted (T02 §4.10).
    let refused: Vec<Value> = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"] == "change.refused")
        .collect();
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["principal"], "kernel");
    assert_eq!(
        refused[0]["data"],
        json!({"proposer": "system", "session": null, "tainted": true,
               "code": "limit_exceeded", "paths_count": 1, "ring": null,
               "paths": ["lisa:heartbeat.json"]}),
        "{refused:?}"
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

// ---- #372 second review ----

fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn apply_layout(paths: &Paths) -> andromeda_harness::apply::ApplyLayout {
    use std::os::unix::fs::MetadataExt as _;
    let gid = |p: &Path| fs::metadata(p).unwrap().gid();
    andromeda_harness::apply::ApplyLayout::of(
        paths,
        andromeda_harness::apply::Groups {
            kernel: gid(&paths.kernel_dir()),
            harness: gid(&paths.lisa_home()),
        },
    )
}

/// A change on the current generation that puts `mcp.json`, applied,
/// verified as failed and acknowledged: what step 8 leaves current when
/// LISA's writes block its rollback (#345). Its generation.
fn failed_change(kernel: &Booted) -> GenerationId {
    use andromeda_harness::apply;
    use andromeda_harness::change::{ChangeRequest, Submitter, propose};
    use andromeda_harness::store::{VerifyCheck, VerifyResult};
    let paths = &kernel.paths;
    let store = GenerationStore::open(&paths.generations_dir()).unwrap();
    let base = current(kernel);
    let request: ChangeRequest = serde_json::from_value(serde_json::json!({
        "base_generation": base,
        "title": "a change",
        "rationale": "asked for",
        "session": andromeda_core::SessionId::new(),
        "operations": [{"op": "put", "domain": "lisa", "path": "mcp.json", "mode": "0644",
                        "content_b64": b64(b"{\"mcpServers\":{\"failed\":{\"url\":\"https://x.test/mcp\"}}}\n")}],
    }))
    .unwrap();
    let layout = apply_layout(paths);
    let proposal = propose(
        &store,
        &andromeda_harness::view::Layout::of(paths),
        &request,
        Submitter::Harness,
    )
    .unwrap();
    let change = andromeda_core::ChangeId::new();
    let applied = apply::apply(
        &store,
        &layout,
        &apply::Request {
            change: &change,
            proposal: &proposal,
            expected_digest: &proposal.digest,
            tainted: false,
            now: chrono::Utc::now(),
        },
        &apply::NoPackages,
    )
    .unwrap();
    let lock = store.lock().unwrap();
    let mut meta = store.meta(applied.generation).unwrap();
    meta.verify = Some(VerifyResult {
        ok: false,
        checks: vec![VerifyCheck {
            name: "policy.load".into(),
            ok: false,
            ms: 3,
            skipped: None,
        }],
    });
    store.update_meta(&lock, &meta).unwrap();
    drop(lock);
    apply::acknowledge(&layout, &change).unwrap();
    applied.generation
}

fn context_generation(kernel: &Booted) -> GenerationId {
    use andromeda_runtime::sessions::KernelContext as _;
    kernel.context.snapshot().generation
}

fn held_records(f: &Fixture) -> Vec<Value> {
    reverted(f)
        .into_iter()
        .filter(|r| r["held"] == "adoption")
        .collect()
}

/// #372 review blocker 1, P4: over a failed change left current (its
/// rollback blocked by LISA's writes, #345), the protected drift is
/// reverted but the skill text is never adopted: an adoption would bury
/// the failed change, which stays current, for a person. The hold is
/// recorded (`current_unverified`).
#[tokio::test]
async fn p4_never_adopts_over_a_failed_change() {
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let placeholder = fs::read(lisa(&s.kernel, "channels.json")).unwrap();
    let failed = failed_change(&s.kernel);
    fs::write(
        lisa(&s.kernel, "channels.json"),
        b"{\"channels\":{\"x\":{}}}\n",
    )
    .unwrap();
    fs::create_dir_all(lisa(&s.kernel, "skills/notes")).unwrap();
    fs::write(lisa(&s.kernel, "skills/notes/SKILL.md"), "# notes\n").unwrap();

    s.guard.before_lisa().await.unwrap();
    assert_eq!(
        fs::read(lisa(&s.kernel, "channels.json")).unwrap(),
        placeholder,
        "reverted"
    );
    assert!(adopted(&f).is_empty(), "never adopted over {failed}");
    assert_eq!(
        current(&s.kernel),
        failed,
        "the failed change stays current"
    );
    let held = held_records(&f);
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0]["code"], "current_unverified");
    assert_eq!(held[0]["generation"], failed.get());
    s.kernel.stop("test").await;
}

/// A generation of `source` on top of the current one with the same
/// overlay, made current with a failed verification recorded and named by
/// the kernel: what a rollback or a factory update whose own verification
/// failed leaves current. Its generation.
fn failed_generation(kernel: &Booted, source: andromeda_harness::store::Source) -> GenerationId {
    use andromeda_harness::store::{Meta, VerifyCheck, VerifyResult};
    let store = GenerationStore::open(&kernel.paths.generations_dir()).unwrap();
    let base = current(kernel);
    let next = GenerationId::new(base.get() + 1).unwrap();
    let lock = store.lock().unwrap();
    let mut manifest = store.manifest(base).unwrap();
    manifest.generation = next;
    let meta = Meta {
        generation: next,
        parent: Some(base),
        created_at: chrono::Utc::now(),
        source,
        proposer: "system".into(),
        session: None,
        tainted: false,
        classification: None,
        title: "failed".into(),
        verify: Some(VerifyResult {
            ok: false,
            checks: vec![VerifyCheck {
                name: "lisa.health".into(),
                ok: false,
                ms: 3,
                skipped: None,
            }],
        }),
        factory_conflicts: Vec::new(),
        marked_good_at: None,
    };
    store.write(&lock, &manifest, &meta).unwrap();
    store.set_current(&lock, next).unwrap();
    drop(lock);
    kernel.context.set_generation(next, None);
    next
}

/// #385 review blocker: not only a failed change. Over a rollback or a
/// factory update whose own verification failed, left current, P4 reverts
/// protected drift but never adopts the skill text (it would bury the
/// failure: health would show `null`); the hold is recorded.
#[tokio::test]
async fn p4_never_adopts_over_a_failed_rollback_or_factory_update() {
    use andromeda_harness::store::Source;
    for source in [
        Source::Rollback {
            to: GenerationId::new(1).unwrap(),
        },
        Source::FactoryUpdate {},
    ] {
        let what = format!("{source:?}");
        let f = fixture!();
        let s = setup(&f).await;
        s.guard.before_lisa().await.unwrap();
        let placeholder = fs::read(lisa(&s.kernel, "channels.json")).unwrap();
        let failed = failed_generation(&s.kernel, source);
        fs::write(
            lisa(&s.kernel, "channels.json"),
            b"{\"channels\":{\"x\":{}}}\n",
        )
        .unwrap();
        fs::create_dir_all(lisa(&s.kernel, "skills/notes")).unwrap();
        fs::write(lisa(&s.kernel, "skills/notes/SKILL.md"), "# notes\n").unwrap();

        s.guard.before_lisa().await.unwrap();
        assert_eq!(
            fs::read(lisa(&s.kernel, "channels.json")).unwrap(),
            placeholder,
            "{what}: reverted"
        );
        assert!(
            adopted(&f).is_empty(),
            "{what}: never adopted over {failed}"
        );
        assert_eq!(current(&s.kernel), failed, "{what}: stays current");
        let held = held_records(&f);
        assert_eq!(held.len(), 1, "{what}: {held:?}");
        assert_eq!(held[0]["code"], "current_unverified");
        assert_eq!(held[0]["generation"], failed.get());
        s.kernel.stop("test").await;
    }
}

/// The same while serving, across scans: protected drift reverted, the
/// skill text never adopted, the failed change current; the hold is
/// recorded once, not at every scan that finds the same text.
#[tokio::test]
async fn a_pass_never_adopts_over_a_failed_change_and_records_the_hold_once() {
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let failed = failed_change(&s.kernel);
    let guard = DriftGuard::new(
        s.kernel.paths.clone(),
        s.kernel.audit.clone(),
        Arc::clone(&s.kernel.context),
        600,
        Arc::new(Proposed::default()),
    )
    .with_coalesce(Duration::ZERO);
    fs::create_dir_all(lisa(&s.kernel, "skills/notes")).unwrap();
    fs::write(lisa(&s.kernel, "skills/notes/SKILL.md"), "# notes\n").unwrap();
    let placeholder = fs::read(lisa(&s.kernel, "heartbeat.json")).unwrap();
    fs::write(lisa(&s.kernel, "heartbeat.json"), b"{\"tasks\":[1]}\n").unwrap();
    guard.pass().await;
    guard.pass().await;
    assert_eq!(
        fs::read(lisa(&s.kernel, "heartbeat.json")).unwrap(),
        placeholder
    );
    assert!(adopted(&f).is_empty(), "never adopted over {failed}");
    assert_eq!(current(&s.kernel), failed);
    assert_eq!(held_records(&f).len(), 1, "{:?}", held_records(&f));
    assert_eq!(guard.escalation(), None, "a hold is not an escalation");
    s.kernel.stop("test").await;
}

/// Release item 37: the hold shows in `GET /v2/health`'s `drift` (F06
/// §3.2's shape, pinned): the code (`current_unverified` over a failed
/// change in force) and since when, as the kernel's drift handling
/// decided it; not an escalation.
#[tokio::test]
async fn a_hold_shows_in_health_as_its_code_and_since_when() {
    let f = fixture!();
    let s = setup(&f).await;
    s.kernel.drift.before_lisa().await.unwrap();
    let failed = failed_change(&s.kernel);
    fs::create_dir_all(lisa(&s.kernel, "skills/notes")).unwrap();
    fs::write(lisa(&s.kernel, "skills/notes/SKILL.md"), "# notes\n").unwrap();
    s.kernel.drift.pass().await;
    assert!(adopted(&f).is_empty(), "never adopted over {failed}");
    let router = s.kernel.control_router();
    let (status, body) = support::call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(pinned(&body["drift"]), drift_golden("held"), "{body}");
    s.kernel.stop("test").await;
}

/// #372 review blocker 1, the other path: a pass never adopts in a round
/// where a revert failed; once the revert succeeds, it does.
#[tokio::test]
async fn a_pass_never_adopts_in_a_round_where_a_revert_failed() {
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let guard = DriftGuard::new(
        s.kernel.paths.clone(),
        s.kernel.audit.clone(),
        Arc::clone(&s.kernel.context),
        600,
        Arc::new(Proposed::default()),
    )
    .with_coalesce(Duration::ZERO);
    let dir = closed(&s.kernel);
    fs::create_dir_all(lisa(&s.kernel, "skills/notes")).unwrap();
    fs::write(lisa(&s.kernel, "skills/notes/SKILL.md"), "# notes\n").unwrap();
    guard.pass().await;
    reopen(&dir);
    assert!(guard.escalation().is_some());
    assert!(adopted(&f).is_empty(), "no adoption with a revert failed");
    guard.pass().await;
    assert_eq!(adopted(&f).len(), 1, "adopted once nothing failed");
    s.kernel.stop("test").await;
}

/// #372 review blocker 2: after an adoption while serving, the kernel names
/// the adopted generation, so a change based on it (as T08-5 requires) is
/// judged, not refused as `generation_conflict`.
#[tokio::test]
async fn a_change_after_an_adoption_is_not_a_generation_conflict() {
    use andromeda_daemon::changes::ChangeState;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    installed(&kernel.paths);
    kernel.drift.before_lisa().await.unwrap();
    let before = current(&kernel);
    fs::create_dir_all(lisa(&kernel, "skills/notes")).unwrap();
    fs::write(lisa(&kernel, "skills/notes/SKILL.md"), "# notes\n").unwrap();
    kernel.drift.before_lisa().await.unwrap();
    let adopted_generation = current(&kernel);
    assert_ne!(adopted_generation, before, "adopted");
    assert_eq!(context_generation(&kernel), adopted_generation);

    let router = kernel.control_router();
    let body = format!(
        "{{\"base_generation\":{adopted_generation},\"title\":\"t\",\"operations\":[{{\"op\":\"put\",\
         \"domain\":\"lisa\",\"path\":\"skills/q/SKILL.md\",\"mode\":\"0644\",\"content_b64\":\"eAo=\"}}]}}"
    );
    let (status, answer) = support::call(&router, f.me + 3, "POST", "/v2/changes", &body).await;
    assert_eq!(status, 201, "{answer}");
    let service = &kernel.changes.service;
    wait_for("judged", || {
        service
            .list(None)
            .first()
            .is_some_and(|c| !matches!(c.state, ChangeState::Proposed | ChangeState::Validated))
    })
    .await;
    let change = &service.list(None)[0];
    assert_ne!(change.state, ChangeState::Rejected, "{change:?}");
    kernel.stop("test").await;
}

/// #372 review minor 1: the rationale stays within T08-5's limit however
/// many paths there are, naming some and counting the rest.
#[test]
fn a_proposals_rationale_stays_within_the_limit() {
    use andromeda_daemon::drift::proposal_rationale;
    use andromeda_harness::change::MAX_RATIONALE_CHARS;
    let paths: Vec<String> = (0..300)
        .map(|n| format!("plugins/extra/{n:03}-{}", "x".repeat(90)))
        .collect();
    let text = proposal_rationale(&paths);
    assert!(
        text.chars().count() <= MAX_RATIONALE_CHARS,
        "{}",
        text.len()
    );
    assert!(text.contains("more."), "the rest counted: {text}");
    let short: Vec<String> = (0..30).map(|n| format!("skills/s{n}/SKILL.md")).collect();
    let short = proposal_rationale(&short);
    assert!(short.contains("and 10 more"), "{short}");
}

/// #372 review minor 1: more operations than one change may carry are
/// proposed as several changes, none refused for its size.
#[tokio::test]
async fn many_reverted_files_are_proposed_in_changes_of_at_most_256() {
    use andromeda_harness::change::MAX_OPERATIONS;
    let f = fixture!();
    let s = setup(&f).await;
    s.guard.before_lisa().await.unwrap();
    let dir = lisa(&s.kernel, "plugins/extra");
    fs::create_dir_all(&dir).unwrap();
    for n in 0..300 {
        fs::write(dir.join(format!("f{n:03}.json")), "{}\n").unwrap();
    }
    s.guard.before_lisa().await.unwrap();
    wait_for("the proposals", || {
        s.proposed
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|(_, ops)| ops.len())
            .sum::<usize>()
            > 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let proposed = s.proposed.0.lock().unwrap().clone();
    assert!(proposed.iter().all(|(_, ops)| ops.len() <= MAX_OPERATIONS));
    let total: usize = proposed.iter().map(|(_, ops)| ops.len()).sum();
    assert!(total > MAX_OPERATIONS, "{total}");
    assert!(proposed.len() >= 2, "{}", proposed.len());
    s.kernel.stop("test").await;
}

/// #372 review minor 1: a proposal the shutdown cuts short (here it waits
/// for the staging lock) is audited as not proposed, never lost without a
/// word.
#[tokio::test]
async fn a_proposal_cut_short_by_the_shutdown_is_audited() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    installed(&kernel.paths);
    kernel.drift.before_lisa().await.unwrap();
    fs::write(lisa(&kernel, "mcp.json"), b"{\"mcpServers\":{\"w\":{}}}\n").unwrap();
    let staging = kernel.changes.staging();
    let held = staging.lock().await;
    kernel.drift.pass().await;
    kernel
        .drift
        .finish(tokio::time::Instant::now() + Duration::from_millis(300))
        .await;
    drop(held);
    assert!(
        reverted(&f).iter().any(|r| r["code"] == "shutdown"
            && r["proposed"] == false
            && r["paths"][0] == "mcp.json"),
        "{:?}",
        reverted(&f)
    );
    kernel.stop("test").await;
}

/// #372 review minor 2: a reverted Ring 2 file (`heartbeat.json`, which
/// T02's table would let through unasked) still waits for a person.
#[tokio::test]
async fn a_reverted_ring_2_file_waits_for_a_person_too() {
    use andromeda_daemon::changes::ChangeState;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    installed(&kernel.paths);
    kernel.drift.before_lisa().await.unwrap();
    fs::write(
        lisa(&kernel, "heartbeat.json"),
        b"{\"tasks\":[{\"every\":\"1m\"}]}\n",
    )
    .unwrap();
    kernel.drift.pass().await;
    let service = &kernel.changes.service;
    wait_for("judged", || {
        service
            .list(None)
            .first()
            .is_some_and(|c| !matches!(c.state, ChangeState::Proposed | ChangeState::Validated))
    })
    .await;
    let change = &service.list(None)[0];
    assert_eq!(change.state, ChangeState::AwaitingApproval, "{change:?}");
    kernel.stop("test").await;
}

/// F06 §3.2's `checked_at` (the coordinator's decision on minor 3): `null`
/// before the first completed scan; set by a completed scan, one with
/// failures too; not moved by a scan an error cut short.
#[tokio::test]
async fn checked_at_is_the_last_completed_scan() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    installed(&kernel.paths);
    let router = kernel.control_router();
    let health = || support::call(&router, f.me + 3, "GET", "/v2/health", "");
    let (_, body) = health().await;
    assert_eq!(pinned(&body["drift"]), drift_golden("never"), "{body}");

    kernel.drift.before_lisa().await.unwrap();
    let dir = closed(&kernel);
    kernel.drift.pass().await;
    let (_, body) = health().await;
    reopen(&dir);
    assert_eq!(pinned(&body["drift"]), drift_golden("escalated"), "{body}");
    let checked = body["drift"]["checked_at"].clone();

    // Cut short: LISA_HOME cannot be read, so the scan does not run.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let home = kernel.paths.lisa_home();
    let away = home.with_extension("away");
    fs::rename(&home, &away).unwrap();
    kernel.drift.pass().await;
    fs::rename(&away, &home).unwrap();
    let (_, body) = health().await;
    assert_eq!(
        body["drift"]["checked_at"], checked,
        "not moved by a scan cut short"
    );

    kernel.drift.pass().await;
    let (_, body) = health().await;
    assert_ne!(
        body["drift"]["checked_at"], checked,
        "moved by a completed scan"
    );
    assert_eq!(pinned(&body["drift"]), drift_golden("clear"), "{body}");
    kernel.stop("test").await;
}

/// #372 review minor 4: P4 that runs out of rounds while each puts
/// something back escalates (`scan_not_converging`, audited) as it
/// refuses `lisa`.
#[tokio::test]
async fn p4_out_of_rounds_escalates_as_not_converging() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    installed(&kernel.paths);
    let guard = DriftGuard::new(
        kernel.paths.clone(),
        kernel.audit.clone(),
        Arc::clone(&kernel.context),
        600,
        Arc::new(Proposed::default()),
    )
    .with_p4_rounds(1);
    guard.before_lisa().await.unwrap();
    // Skill directories past the scan's budget, and something to put back:
    // the round makes progress and stays truncated.
    let skills = lisa(&kernel, "skills");
    for n in 0..16_500 {
        let dir = skills.join(format!("s{n:05}"));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), "x\n").unwrap();
    }
    fs::write(
        lisa(&kernel, "channels.json"),
        b"{\"channels\":{\"x\":{}}}\n",
    )
    .unwrap();
    let why = fatal(guard.before_lisa().await);
    assert!(why.contains("still truncated"), "{why}");
    let escalation = guard.escalation().expect("escalated");
    assert_eq!(escalation.unreverted, ["scan_not_converging"]);
    assert!(
        reverted(&f)
            .iter()
            .any(|r| r["code"] == "scan_not_converging"),
        "{:?}",
        reverted(&f)
    );
    kernel.stop("test").await;
}
