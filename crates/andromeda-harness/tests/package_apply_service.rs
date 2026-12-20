//! T08-10 through the real `ExecService` (#225 NOTE: a Kernel-origin
//! `package-install` request had never run). `ExecRunner` drives the
//! service; a scripted backend plays the helper and holds the packages.
//! What the fake runner of `package_apply.rs` cannot show: the service takes
//! the runner's requests (origin, profile, account, cwd, network, limits,
//! the apt approval), runs them and audits them.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{
    CallId, ChangeId, EgressControl, ExecLimits, GenerationId, InstallLayout, MachineBoundary,
    NetworkNeed, PackageOp, Paths, PathsConfig, Posture, PostureKind, Principal,
    PrincipalSeparation, SessionId,
};
use andromeda_executor::api::{ExecId, ExitReason};
use andromeda_executor::backend::{BackendError, BoxFut, SandboxBackend};
use andromeda_executor::egress::CredentialTable;
use andromeda_executor::profile::builtin::FACTORY;
use andromeda_executor::profile::{PathContext, ProfileSet};
use andromeda_executor::proto::{
    Account, Applied, AppliedLandlock, AppliedRlimits, AppliedSeccomp, AptDone, AptOperation,
    AptOutcome, AptPhase, AptPhaseStarted, AptRequest, ChannelWithdrawn, Exit, ExitUsage,
    HelperCapabilities, HelperMessage, InetRule, KillAllOk, LandlockStatus, LiveSpawn,
    PackageManagerMode, SpawnId, SpawnRequest, Spawned, Started,
};
use andromeda_executor::service::{EgressConfig, PackageEgress};
use andromeda_executor::spawner::{ControlEvent, ProcessConnection, ProcessControl, ProcessEvent};
use andromeda_executor::store::{
    AuditEvent, AuditSink, CallLookup, CallStore, ExecContext, ExecRules, PolicyLimits, StoreError,
};
use andromeda_executor::{ExecConfig, ExecService};
use andromeda_harness::PackagesToml;
use andromeda_harness::package_apply::{
    ApplyReport, Approval, AptChannel, ExecRunner, FailureReason, PACKAGE_PROFILE, PackagePlan,
    RunStatus, RunnerConfig, Step, apply, apply_recorded, undo,
};
use serde_json::json;
use tokio::sync::{broadcast, mpsc};

// ---------------------------------------------------------------------------
// The helper
// ---------------------------------------------------------------------------

/// Plays the helper: holds the installed packages (`apt:jq`, `npm-g:x`,
/// `npm:x`, `pip:x`, `cargo:x`), answers queries from them and changes
/// them on installs and removals, and records every request.
#[derive(Default)]
struct Helper {
    present: Mutex<BTreeSet<String>>,
    spawned: Mutex<Vec<SpawnRequest>>,
    apt: Mutex<Vec<AptRequest>>,
    /// The channel was withdrawn after an integrity failure.
    withdrawn: AtomicBool,
}

fn capabilities(withdrawn: bool) -> HelperCapabilities {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../andromeda-executor/tests/golden/hello_ok.json"
    ))
    .unwrap();
    match HelperMessage::decode(&text).unwrap() {
        HelperMessage::HelloOk(ok) => {
            let mut caps = *ok.capabilities.unwrap();
            caps.root_package_manager.mode = PackageManagerMode::On;
            caps.root_package_manager.available = !withdrawn;
            caps.root_package_manager.withdrawn = withdrawn.then_some(ChannelWithdrawn::Integrity);
            caps
        }
        other => panic!("{other:?}"),
    }
}

fn usage() -> ExitUsage {
    ExitUsage {
        cpu_user_ms: Some(1),
        cpu_sys_ms: Some(1),
        memory_peak_bytes: Some(1024),
    }
}

fn rlimits() -> AppliedRlimits {
    AppliedRlimits {
        core: 0,
        nofile: 65536,
        cpu: None,
        nproc: None,
        address_space: None,
    }
}

/// What a tool-account start applies: everything the helper reported.
fn applied(request: &SpawnRequest) -> Applied {
    Applied {
        spawn_id: request.spawn_id,
        launch_digest: request.launch_digest().unwrap(),
        program_resolved: resolved(&request.program),
        uid: 1000,
        gid: 1000,
        groups: vec![953],
        no_new_privs: true,
        rlimits: rlimits(),
        landlock: AppliedLandlock {
            status: LandlockStatus::FullyEnforced,
            abi: Some(6),
            rules: 1,
            net: false,
            scopes: vec![],
            skipped: vec![],
        },
        seccomp: Some(AppliedSeccomp {
            policy: "standard".into(),
            inet: InetRule::DenyAll,
        }),
        cgroup: true,
        hidden_ok: true,
        caps: Vec::new(),
        mount_ns: None,
    }
}

/// What an apt phase applies (T06 §4.4.3): the five capabilities, the
/// package-manager seccomp policy.
fn apt_applied(request: &AptRequest) -> Box<Applied> {
    Box::new(Applied {
        spawn_id: request.spawn_id,
        launch_digest: request.launch_digest().unwrap(),
        program_resolved: "/usr/bin/apt-get".into(),
        uid: 0,
        gid: 0,
        groups: vec![],
        no_new_privs: true,
        rlimits: rlimits(),
        landlock: AppliedLandlock {
            status: LandlockStatus::FullyEnforced,
            abi: Some(6),
            rules: 1,
            net: true,
            scopes: vec![],
            skipped: vec![],
        },
        seccomp: Some(AppliedSeccomp {
            policy: "package-manager".into(),
            inet: InetRule::DenyDgramRaw,
        }),
        cgroup: true,
        hidden_ok: true,
        caps: ["chown", "dac_override", "fowner", "fsetid", "setfcap"]
            .map(str::to_owned)
            .to_vec(),
        mount_ns: None,
    })
}

fn resolved(program: &str) -> String {
    if program.starts_with('/') {
        program.to_owned()
    } else {
        format!("/usr/bin/{program}")
    }
}

/// `apt:jq`, `npm:left-pad`, `npm-g:typescript`, `pip:requests`,
/// `cargo:ripgrep`, from a command line.
fn key_of(argv: &[String]) -> String {
    let last = argv.last().cloned().unwrap_or_default();
    match argv[0].as_str() {
        "/usr/bin/dpkg-query" => format!("apt:{last}"),
        "npm" => {
            let name = last.split('@').next().unwrap().to_owned();
            let scope = if argv.iter().any(|a| a == "--global") {
                "npm-g"
            } else {
                "npm"
            };
            format!("{scope}:{name}")
        }
        "python3" => format!("pip:{}", last.split("==").next().unwrap()),
        "cargo" => format!("cargo:{last}"),
        other => panic!("unexpected program {other}"),
    }
}

impl Helper {
    /// Exit code, stdout and stderr of one command line, as the package
    /// managers answer (`package_apply.rs`'s fake runner answers the same
    /// way: a query tells "absent" from "unknown" by both).
    fn answer(&self, argv: &[String]) -> (i32, String, String) {
        let mut present = self.present.lock().unwrap();
        let key = key_of(argv);
        let name = argv.last().unwrap();
        let here = present.contains(&key);
        let verb = argv.get(1).map(String::as_str);
        match (argv[0].as_str(), verb) {
            ("/usr/bin/dpkg-query", _) if here => (0, "ii \n".into(), String::new()),
            ("/usr/bin/dpkg-query", _) => (
                1,
                String::new(),
                format!("dpkg-query: no packages found matching {name}\n"),
            ),
            ("npm", Some("ls")) if here => (
                0,
                format!(r#"{{"dependencies":{{"{name}":{{"version":"1.0.0"}}}}}}"#),
                String::new(),
            ),
            ("npm", Some("ls")) => (1, "{}".into(), String::new()),
            ("python3", _) if argv.iter().any(|a| a == "show") => {
                if here {
                    (0, format!("Name: {name}\nVersion: 1.0\n"), String::new())
                } else {
                    (
                        1,
                        String::new(),
                        format!("WARNING: Package(s) not found: {name}\n"),
                    )
                }
            }
            ("cargo", Some("install")) if argv.iter().any(|a| a == "--list") => {
                let mut list = String::new();
                for c in present.iter().filter_map(|k| k.strip_prefix("cargo:")) {
                    writeln!(list, "{c} v1.0.0:\n    {c}").unwrap();
                }
                (0, list, String::new())
            }
            (_, Some("install")) => {
                present.insert(key);
                (0, String::new(), String::new())
            }
            (_, Some("uninstall")) => {
                present.remove(&key);
                (0, String::new(), String::new())
            }
            ("python3", _) if argv.iter().any(|a| a == "uninstall") => {
                present.remove(&key);
                (0, String::new(), String::new())
            }
            ("python3", _) if argv.iter().any(|a| a == "install") => {
                present.insert(key);
                (0, String::new(), String::new())
            }
            other => panic!("unexpected command line {other:?}: {argv:?}"),
        }
    }
}

impl SandboxBackend for Helper {
    fn name(&self) -> String {
        "linux-landlock".into()
    }
    fn capabilities(&self) -> Option<HelperCapabilities> {
        Some(capabilities(self.withdrawn.load(Ordering::SeqCst)))
    }
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        self.spawned.lock().unwrap().push(request.clone());
        let mut argv = vec![request.program.clone()];
        argv.extend(request.args.iter().cloned());
        let (code, stdout, stderr) = self.answer(&argv);
        let (event_tx, events) = mpsc::channel(32);
        let (control, control_rx) = mpsc::channel::<ProcessControl>(32);
        tokio::spawn(async move {
            let _control_rx = control_rx;
            let id = request.spawn_id;
            let digest = request.launch_digest().unwrap();
            let applied = applied(&request);
            for event in [
                ProcessEvent::Spawned(Spawned {
                    spawn_id: id,
                    pid: 4242,
                    cgroup: None,
                    launch_digest: digest.clone(),
                }),
                ProcessEvent::Started(Started {
                    spawn_id: id,
                    program_resolved: applied.program_resolved.clone(),
                    applied: Box::new(applied),
                    launch_digest: digest,
                }),
                ProcessEvent::Stdout(stdout.into_bytes()),
                ProcessEvent::Stderr(stderr.into_bytes()),
                ProcessEvent::Exit(Exit {
                    spawn_id: id,
                    exit_code: Some(code),
                    signal: None,
                    usage: usage(),
                    oom_kill: false,
                    leftovers_killed: 0,
                    backstop: false,
                }),
            ] {
                let _ = event_tx.send(event).await;
            }
        });
        Box::pin(async move { Ok(ProcessConnection { events, control }) })
    }
    fn apt(&self, request: AptRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        self.apt.lock().unwrap().push(request.clone());
        {
            let mut present = self.present.lock().unwrap();
            for name in &request.packages {
                let key = format!("apt:{name}");
                match request.operation {
                    AptOperation::Install => present.insert(key),
                    AptOperation::Remove => present.remove(&key),
                    AptOperation::Update => false,
                };
            }
        }
        let (event_tx, events) = mpsc::channel(32);
        let (control, control_rx) = mpsc::channel::<ProcessControl>(32);
        tokio::spawn(async move {
            let _control_rx = control_rx;
            let phases: &[AptPhase] = match request.operation {
                AptOperation::Update => &[AptPhase::Update],
                AptOperation::Install => {
                    &[AptPhase::Download, AptPhase::Preflight, AptPhase::Install]
                }
                AptOperation::Remove => &[AptPhase::Remove],
            };
            for phase in phases {
                let _ = event_tx
                    .send(ProcessEvent::AptPhase(AptPhaseStarted {
                        spawn_id: request.spawn_id,
                        phase: *phase,
                        pid: 77,
                        applied: apt_applied(&request),
                    }))
                    .await;
            }
            let _ = event_tx
                .send(ProcessEvent::AptDone(Box::new(AptDone {
                    spawn_id: request.spawn_id,
                    outcome: AptOutcome::Succeeded,
                    phase: phases.last().copied(),
                    exit_code: Some(0),
                    signal: None,
                    usage: usage(),
                    oom_kill: false,
                    leftovers_killed: 0,
                    backstop: false,
                    refused: vec![],
                    integrity: vec![],
                    audited: vec![],
                    new_privileged: vec![],
                    read_only_anchor: vec![],
                    inventory_truncated: false,
                    error: None,
                })))
                .await;
        });
        Box::pin(async move { Ok(ProcessConnection { events, control }) })
    }
    fn attach(&self, _: SpawnId) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn list(&self) -> BoxFut<'_, Result<Vec<LiveSpawn>, BackendError>> {
        Box::pin(async { Ok(vec![]) })
    }
    fn kill_all(&self, _: Vec<Account>, _: bool) -> BoxFut<'_, Result<KillAllOk, BackendError>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn unblock(&self, _: Vec<Account>) -> BoxFut<'_, Result<(), BackendError>> {
        Box::pin(async { Ok(()) })
    }
    fn subscribe(&self) -> broadcast::Receiver<ControlEvent> {
        broadcast::channel(1).1
    }
}

// ---------------------------------------------------------------------------
// The service's other ports
// ---------------------------------------------------------------------------

/// No harness calls: every request here is the kernel's.
struct NoCalls;

impl CallStore for NoCalls {
    fn authorized_execute(
        &self,
        _: SessionId,
        _: CallId,
    ) -> BoxFut<'_, Result<CallLookup, StoreError>> {
        panic!("a package step looked up a harness call")
    }
    fn consume_execute(
        &self,
        _: SessionId,
        _: CallId,
        _: ExecId,
    ) -> BoxFut<'_, Result<bool, StoreError>> {
        panic!("a package step consumed a harness call")
    }
}

#[derive(Default)]
struct Audit {
    events: Mutex<Vec<AuditEvent>>,
    seq: AtomicU64,
}

impl AuditSink for Audit {
    fn append(&self, event: AuditEvent) -> BoxFut<'_, Result<u64, StoreError>> {
        self.events.lock().unwrap().push(event);
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        Box::pin(async move { Ok(seq) })
    }
}

struct Context {
    stopped: AtomicBool,
}

fn limits() -> PolicyLimits {
    PolicyLimits {
        wall_seconds: 3600,
        memory_bytes: 4 << 30,
        max_processes: 1024,
        output_bytes: 8 << 20,
    }
}

impl ExecContext for Context {
    fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }
    fn posture(&self) -> Posture {
        Posture {
            kind: PostureKind::Disposable,
            boundary: MachineBoundary::Container,
            principal_separation: PrincipalSeparation::Full,
            egress_control: EgressControl::Enforced,
            sandbox_backend: "linux-landlock".into(),
            sandbox_features: BTreeSet::default(),
            personal_mounts: vec![],
            cpu_limit_millis: Some(2000),
            memory_limit_bytes: Some(6 << 30),
            degraded: vec![],
            determined_at: "2026-12-03T15:00:00Z".parse().unwrap(),
        }
    }
    fn posture_digest(&self) -> String {
        self.posture().digest().unwrap()
    }
    fn generation(&self) -> GenerationId {
        GenerationId::new(18).unwrap()
    }
    fn rules(&self) -> ExecRules {
        ExecRules {
            default_profile: andromeda_executor::proto::ProfileName::new("workspace").unwrap(),
            max: limits(),
            ceiling: limits(),
            max_network: NetworkNeed::Full,
        }
    }
}

struct World {
    service: ExecService,
    helper: Arc<Helper>,
    audit: Arc<Audit>,
    home: PathBuf,
    root: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn world(present: &[&str]) -> World {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    // Not under /tmp: the factory profiles grant /tmp for writing.
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "package-apply-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&root);
    // The default `.home` stands in for andromeda-init's step 3, which
    // production now always has; the missing-home case is
    // a_missing_tool_home_fails_the_apply_before_any_step.
    std::fs::create_dir_all(root.join("ws/.home")).unwrap();
    // 0700 whatever the umask: a home its group could write is refused.
    std::fs::set_permissions(
        root.join("ws/.home"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    std::fs::create_dir_all(root.join("home/kernel/exec")).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let paths = Paths::resolve(
        &InstallLayout::LinuxFhs,
        &PathsConfig {
            home: Some(root.join("home")),
            workspace: Some(root.join("ws")),
            ..PathsConfig::default()
        },
    )
    .unwrap();
    let profiles = ProfileSet::from_texts(
        FACTORY,
        &PathContext {
            paths: paths.clone(),
            tool_uid: 1000,
        },
    );
    let helper = Arc::new(Helper::default());
    helper
        .present
        .lock()
        .unwrap()
        .extend(present.iter().map(|p| (*p).to_owned()));
    let audit = Arc::new(Audit::default());
    let home = root.join("ws/.home");
    let config = ExecConfig {
        max_concurrent_exec: 4,
        max_concurrent_exec_per_session: 4,
        kill_grace: Duration::from_millis(200),
        keepalive: Duration::from_secs(15),
        authorization_ttl: chrono::Duration::seconds(300),
        spill_max_bytes: 1 << 20,
        spill_retention: Duration::from_secs(24 * 3600),
        spill_gid: None,
        client_stall: Duration::from_secs(120),
        spawn_timeout: Duration::from_secs(30),
        retention: Duration::from_secs(600),
        spill_dir: root.join("home/cache/exec"),
        inflight_path: root.join("home/kernel/exec/inflight.json"),
        control_socket: paths.control_socket(),
        tool_account: "agent".into(),
        tool_home: home.clone(),
        tool_uid: None,
        kernel_uid: 950,
        egress: Some(EgressConfig {
            credentials: Arc::new(CredentialTable::default()),
            listen: "127.0.0.1:7780".parse().unwrap(),
        }),
        tools: None,
        tool_run_homes: root.join("homes"),
    };
    let service = ExecService::open(
        helper.clone(),
        profiles,
        Arc::new(Context {
            stopped: AtomicBool::new(false),
        }),
        Arc::new(NoCalls),
        audit.clone(),
        config,
    )
    .await
    .unwrap();
    World {
        service,
        helper,
        audit,
        home,
        root,
    }
}

fn runner_config(home: &Path) -> RunnerConfig {
    let limits = |wall_seconds| ExecLimits {
        wall_seconds,
        cpu_seconds: None,
        memory_bytes: None,
        max_processes: None,
        output_bytes: 1 << 20,
    };
    RunnerConfig {
        home: home.to_owned(),
        install_limits: limits(900),
        quick_limits: limits(60),
        apt_wall_seconds: 900,
        egress: PackageEgress {
            hosts: vec!["deb.debian.org".into()],
            ports: vec![80, 443],
        },
    }
}

fn manifest(body: &str) -> PackagesToml {
    PackagesToml::parse(&format!("schema = 1\n{body}")).unwrap()
}

const OLD: &str = r#"
[[apt]]
name = "jq"
[[npm]]
name = "eslint"
global = true
"#;

const NEW: &str = r#"
[[apt]]
name = "ripgrep"
[[npm]]
name = "left-pad"
[[pip]]
name = "requests"
version = "2.32.3"
[[cargo]]
name = "fd-find"
version = "10.2.0"
"#;

fn plan(home: &Path) -> PackagePlan {
    let diff = PackagesToml::diff(&manifest(OLD), &manifest(NEW));
    let approval = Approval {
        change: "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10"
            .parse::<ChangeId>()
            .unwrap(),
        generation: GenerationId::new(18).unwrap(),
    };
    let owned = BTreeSet::from(["jq".to_owned()]);
    PackagePlan::new(&diff, approval, home, &owned).unwrap()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// An apply and its undo, every step through the service: each command
/// line is a kernel execution in the `package-install` profile, as the tool
/// account in its home, with the network its purpose allows; each apt run
/// carries the approval; every one is audited and its record is in the
/// report.
#[tokio::test]
async fn an_apply_and_its_undo_run_through_the_exec_service() {
    let w = world(&["apt:jq", "npm-g:eslint"]).await;
    let runner = ExecRunner::new(&w.service, runner_config(&w.home));
    let plan = plan(&w.home);
    let report = apply(&plan, &runner).await;
    assert!(report.ok(), "{report:#?}");
    assert!(report.not_run.is_empty() && report.deferred.is_empty());
    for record in &report.ran {
        assert!(
            record.outcome.audit_seq.is_some(),
            "not audited: {record:#?}"
        );
        assert!(
            matches!(
                record.outcome.status,
                RunStatus::Exec {
                    reason: ExitReason::Exited,
                    exit_code: Some(0),
                    error: None,
                    signal: _,
                } | RunStatus::Apt {
                    outcome: AptOutcome::Succeeded,
                    error: None,
                    ..
                }
            ),
            "{record:#?}"
        );
    }
    {
        let present = w.helper.present.lock().unwrap();
        for key in [
            "apt:ripgrep",
            "npm:left-pad",
            "pip:requests",
            "cargo:fd-find",
        ] {
            assert!(present.contains(key), "{key} not installed: {present:?}");
        }
        for key in ["apt:jq", "npm-g:eslint"] {
            assert!(!present.contains(key), "{key} not removed: {present:?}");
        }
    }

    check_requests(&w, &plan);
    assert_eq!(
        apt_runs(&w),
        [
            (AptOperation::Update, vec![], true),
            (AptOperation::Install, vec!["ripgrep".to_owned()], true),
            (AptOperation::Remove, vec!["jq".to_owned()], false),
        ]
    );
    check_audit(&w);
    check_records(&w, &report);

    // The undo takes out what the apply installed, through the same service.
    let before = w.helper.spawned.lock().unwrap().len();
    let undone = undo(&report, &runner).await;
    assert!(undone.complete(), "{undone:#?}");
    let present = w.helper.present.lock().unwrap().clone();
    for key in [
        "apt:ripgrep",
        "npm:left-pad",
        "pip:requests",
        "cargo:fd-find",
    ] {
        assert!(!present.contains(key), "{key} still installed: {present:?}");
    }
    assert!(w.helper.spawned.lock().unwrap().len() > before);
    // Its command lines and its runs are checked like the apply's (#290
    // review): the profile, the home, no network, the kernel's, audited.
    check_requests(&w, &plan);
    assert_eq!(
        apt_runs(&w).last().unwrap(),
        &(AptOperation::Remove, vec!["ripgrep".to_owned()], false)
    );
    check_audit(&w);
}

/// The apt runs in order: operation, names, and whether a proxy credential
/// came with it (only the runs that download).
fn apt_runs(w: &World) -> Vec<(AptOperation, Vec<String>, bool)> {
    w.helper
        .apt
        .lock()
        .unwrap()
        .iter()
        .map(|r| (r.operation, r.packages.clone(), r.proxy.is_some()))
        .collect()
}

/// Every command line so far: the profile, the home, and the network by
/// purpose (installs reach the registries, the rest nothing).
fn check_requests(w: &World, plan: &PackagePlan) {
    let spawned = w.helper.spawned.lock().unwrap().clone();
    assert_ne!(spawned, []);
    let installs: Vec<Vec<String>> = plan
        .steps()
        .into_iter()
        .filter_map(|step| match step {
            Step::Exec {
                operation: PackageOp::Install,
                argv,
                ..
            } => Some(argv),
            _ => None,
        })
        .collect();
    assert_eq!(installs.len(), 3);
    for request in &spawned {
        assert_eq!(request.profile.as_str(), PACKAGE_PROFILE, "{request:#?}");
        assert_eq!(request.cwd, w.home, "{request:#?}");
        let mut argv = vec![request.program.clone()];
        argv.extend(request.args.iter().cloned());
        let network = if installs.contains(&argv) {
            NetworkNeed::Allowlist
        } else {
            NetworkNeed::None
        };
        assert_eq!(request.network, network, "{request:#?}");
    }
    assert_eq!(
        spawned
            .iter()
            .filter(|r| r.network == NetworkNeed::Allowlist)
            .count(),
        installs.len()
    );
}

/// Each run so far is the kernel's, in the audit (started and finished), as
/// the tool account in the `package-install` profile, or with the approval
/// (apt).
fn check_audit(w: &World) {
    let spawned = w.helper.spawned.lock().unwrap().len();
    let audit = w.audit.events.lock().unwrap().clone();
    let finished: Vec<&AuditEvent> = audit.iter().filter(|e| e.kind == "exec.finished").collect();
    assert_eq!(
        finished.len(),
        spawned + w.helper.apt.lock().unwrap().len(),
        "{audit:#?}"
    );
    assert!(finished.iter().all(|r| r.principal == Principal::Kernel));
    let started: Vec<&AuditEvent> = audit.iter().filter(|e| e.kind == "exec.started").collect();
    assert_eq!(started.len(), finished.len());
    for record in &started {
        assert_eq!(record.principal, Principal::Kernel);
        assert_eq!(record.data["origin"], "kernel", "{record:#?}");
        if record.data["kind"] == "apt" {
            assert_eq!(
                record.data["approval"]["change"],
                "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10"
            );
            assert_eq!(record.data["approval"]["generation"], 18);
        } else {
            assert_eq!(record.data["account"], "tool", "{record:#?}");
            assert_eq!(record.data["profile"], PACKAGE_PROFILE, "{record:#?}");
        }
    }
}

/// Each record of the report points at the `exec.finished` of that very run
/// (the sink numbers records from 1): its `exec.started` has the step's
/// command line, or its apt operation and names, and it ended the way the
/// report says (#290 review: only the record's kind was checked).
fn check_records(w: &World, report: &ApplyReport) {
    let audit = w.audit.events.lock().unwrap().clone();
    for record in &report.ran {
        let seq = usize::try_from(record.outcome.audit_seq.unwrap()).unwrap();
        let finished = &audit[seq - 1];
        assert_eq!(finished.kind, "exec.finished", "{record:#?}");
        let exec = &finished.data["exec"];
        assert!(exec.is_string(), "{finished:#?}");
        let started = audit
            .iter()
            .find(|e| e.kind == "exec.started" && &e.data["exec"] == exec)
            .unwrap_or_else(|| panic!("no exec.started for {exec}"));
        match &record.step {
            Step::Exec { argv, .. } => {
                assert_eq!(started.data["argv_preview"], argv.join(" "), "{started:#?}");
                assert_eq!(finished.data["reason"], "exited", "{finished:#?}");
                assert_eq!(finished.data["exit_code"], 0, "{finished:#?}");
            }
            Step::Apt {
                operation,
                packages,
            } => {
                for data in [&started.data, &finished.data] {
                    assert_eq!(data["kind"], "apt", "{data:#?}");
                    assert_eq!(data["operation"], json!(operation), "{data:#?}");
                    assert_eq!(data["packages"], json!(packages), "{data:#?}");
                }
                assert_eq!(finished.data["outcome"], "succeeded", "{finished:#?}");
            }
        }
    }
}

/// A channel withdrawn after an integrity failure: the executor refuses the
/// apt run as unavailable, as it does a closed one, and the runner tells
/// them apart by the helper's report. The apply fails at its first apt
/// step instead of deferring it (#225 re-review NOTE), and nothing after it
/// runs.
#[tokio::test]
async fn a_withdrawn_channel_fails_the_apply_through_the_service() {
    let w = world(&["apt:jq", "npm-g:eslint"]).await;
    w.helper.withdrawn.store(true, Ordering::SeqCst);
    let runner = ExecRunner::new(&w.service, runner_config(&w.home));
    let report = apply_recorded(&plan(&w.home), &runner, AptChannel::Available, |_| Ok(())).await;
    let failure = report.failure.as_ref().expect("the apply failed");
    assert_eq!(failure.reason, FailureReason::ChannelUnavailable);
    assert_eq!(
        failure.error.as_ref().map(|e| e.code.as_str()),
        Some("package_channel_withdrawn")
    );
    assert_eq!(report.deferred, Vec::<Step>::new());
    assert_eq!(report.ran.len(), 1, "{report:#?}");
    assert_eq!(*w.helper.apt.lock().unwrap(), []);
    // Only the probes ran: nothing reached the network.
    assert!(
        w.helper
            .spawned
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.network == NetworkNeed::None)
    );
}

/// Release item 57: without the tool account's home (a fresh workspace
/// before andromeda-init makes `.home`), the service refuses the first
/// query (`tool_home_unavailable`) and the apply fails before any step with
/// `query_not_run` carrying that error: nothing spawned, nothing installed.
/// The other tests here make the home first, as init does; this one keeps
/// the case that hid the bug (every query failed at the launcher's chdir).
#[tokio::test]
async fn a_missing_tool_home_fails_the_apply_before_any_step() {
    let w = world(&["apt:jq", "npm-g:eslint"]).await;
    std::fs::remove_dir(&w.home).unwrap();
    let runner = ExecRunner::new(&w.service, runner_config(&w.home));
    let plan = plan(&w.home);
    let report = apply_recorded(&plan, &runner, AptChannel::Available, |_| Ok(())).await;
    let failure = report.failure.as_ref().expect("the apply failed");
    assert_eq!(failure.reason, FailureReason::QueryNotRun);
    assert_eq!(
        failure.error.as_ref().map(|e| e.code.as_str()),
        Some("tool_home_unavailable")
    );
    assert!(report.ran.is_empty(), "{report:#?}");
    assert_eq!(report.not_run, plan.steps());
    assert_eq!(report.new, Vec::new());
    assert_eq!(*w.helper.apt.lock().unwrap(), []);
    assert!(w.helper.spawned.lock().unwrap().is_empty());
}
