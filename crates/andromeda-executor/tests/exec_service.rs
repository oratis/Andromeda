//! `ExecService` against a scripted backend (T06 §4.12, §6).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{
    Action, CallId, EgressControl, EnvPolicy, ExecConstraints, ExecLimits, GenerationId,
    InstallLayout, MachineBoundary, NetworkNeed, Paths, PathsConfig, Posture, PostureKind,
    Principal, PrincipalSeparation, SessionId,
};
use andromeda_executor::api::{ExecEvent, ExecRequest, ExitReason, StdinMode};
use andromeda_executor::backend::{BackendError, BoxFut, NoneBackend, SandboxBackend};
use andromeda_executor::profile::builtin::FACTORY;
use andromeda_executor::profile::{PathContext, ProfileSet};
use andromeda_executor::proto::{
    Account, Applied, AppliedLandlock, AppliedRlimits, AppliedSeccomp, Exit, ExitUsage,
    HelperCapabilities, HelperMessage, InetRule, KillAllOk, LandlockStatus, LiveSpawn, ProfileName,
    Signal, SignalTarget, SpawnFailed, SpawnId, SpawnRequest, Spawned, Started,
};
use andromeda_executor::service::action_digest;
use andromeda_executor::spawner::{ControlEvent, ProcessConnection, ProcessControl, ProcessEvent};
use andromeda_executor::store::{
    AuditEvent, AuditSink, AuthorizedExecute, CallLookup, CallStore, ExecContext, ExecRules,
    PolicyLimits, StoreError,
};
use andromeda_executor::{ExecConfig, ExecError, ExecOrigin, ExecService};
use chrono::{DateTime, Utc};
use tokio::sync::{broadcast, mpsc};

// ---------------------------------------------------------------------------
// Fakes
// ---------------------------------------------------------------------------

fn capabilities() -> HelperCapabilities {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/hello_ok.json"
    ))
    .unwrap();
    match HelperMessage::decode(&text).unwrap() {
        HelperMessage::HelloOk(ok) => *ok.capabilities.unwrap(),
        other => panic!("{other:?}"),
    }
}

/// Plays the helper: what a program does is chosen by its name.
#[derive(Default)]
struct FakeBackend {
    spawned: Mutex<Vec<SpawnRequest>>,
    killed_all: AtomicBool,
}

fn applied(request: &SpawnRequest) -> Applied {
    Applied {
        spawn_id: request.spawn_id,
        launch_digest: request.launch_digest().unwrap(),
        program_resolved: format!("/usr/bin/{}", request.program),
        uid: 1000,
        gid: 1000,
        groups: vec![953],
        no_new_privs: true,
        rlimits: AppliedRlimits {
            core: 0,
            nofile: 65536,
            cpu: None,
            nproc: None,
            address_space: None,
        },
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
    }
}

fn exit(id: SpawnId, code: Option<i32>, signal: Option<&str>, oom: bool) -> ProcessEvent {
    ProcessEvent::Exit(Exit {
        spawn_id: id,
        exit_code: code,
        signal: signal.map(str::to_owned),
        usage: ExitUsage {
            cpu_user_ms: Some(1),
            cpu_sys_ms: Some(1),
            memory_peak_bytes: Some(1024),
        },
        oom_kill: oom,
        leftovers_killed: 0,
        backstop: false,
    })
}

async fn script(
    request: SpawnRequest,
    events: mpsc::Sender<ProcessEvent>,
    mut control: mpsc::Receiver<ProcessControl>,
) {
    let id = request.spawn_id;
    let digest = request.launch_digest().unwrap();
    if request.program == "missing" {
        let _ = events
            .send(ProcessEvent::SpawnFailed(SpawnFailed {
                spawn_id: id,
                step: "resolve".into(),
                errno: None,
                message: "not found".into(),
                exit_code: 127,
            }))
            .await;
        return;
    }
    let _ = events
        .send(ProcessEvent::Spawned(Spawned {
            spawn_id: id,
            pid: 4242,
            cgroup: None,
            launch_digest: digest.clone(),
        }))
        .await;
    let mut applied = applied(&request);
    // "weaker" starts without seccomp although the helper reported it.
    if request.program == "weaker" {
        applied.seccomp = None;
    }
    let _ = events
        .send(ProcessEvent::Started(Started {
            spawn_id: id,
            program_resolved: applied.program_resolved.clone(),
            applied: Box::new(applied),
            launch_digest: digest,
        }))
        .await;
    match request.program.as_str() {
        "echo" => {
            let _ = events
                .send(ProcessEvent::Stdout(
                    format!("{}\n", request.args.join(" ")).into_bytes(),
                ))
                .await;
            let _ = events.send(exit(id, Some(0), None, false)).await;
        }
        "big" => {
            for _ in 0..3 {
                let _ = events.send(ProcessEvent::Stdout(vec![b'x'; 8])).await;
            }
            let _ = events.send(ProcessEvent::Stderr(vec![0xff, 0xfe])).await;
            let _ = events.send(exit(id, Some(0), None, false)).await;
        }
        "oom" => {
            let _ = events.send(exit(id, None, Some("KILL"), true)).await;
        }
        _ => loop {
            match control.recv().await {
                Some(ProcessControl::Signal(signal, _))
                    if matches!(signal, Signal::Term | Signal::Kill) =>
                {
                    let _ = events
                        .send(exit(id, None, Some(signal.as_str()), false))
                        .await;
                    return;
                }
                Some(_) => {}
                // The connection closed: the helper kills the process.
                None => return,
            }
        },
    }
}

impl SandboxBackend for FakeBackend {
    fn name(&self) -> String {
        "linux-landlock".into()
    }
    fn capabilities(&self) -> Option<HelperCapabilities> {
        Some(capabilities())
    }
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        self.spawned.lock().unwrap().push(request.clone());
        Box::pin(async move {
            let (event_tx, events) = mpsc::channel(32);
            let (control, control_rx) = mpsc::channel(32);
            tokio::spawn(script(request, event_tx, control_rx));
            Ok(ProcessConnection { events, control })
        })
    }
    fn attach(&self, _: SpawnId) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn list(&self) -> BoxFut<'_, Result<Vec<LiveSpawn>, BackendError>> {
        Box::pin(async { Ok(vec![]) })
    }
    fn kill_all(
        &self,
        accounts: Vec<Account>,
        block_new: bool,
    ) -> BoxFut<'_, Result<KillAllOk, BackendError>> {
        self.killed_all.store(true, Ordering::SeqCst);
        Box::pin(async move {
            Ok(KillAllOk {
                accounts,
                killed_spawns: 0,
                swept_pids: 0,
                remaining: 0,
                blocked: block_new,
            })
        })
    }
    fn unblock(&self, _: Vec<Account>) -> BoxFut<'_, Result<(), BackendError>> {
        Box::pin(async { Ok(()) })
    }
    fn subscribe(&self) -> broadcast::Receiver<ControlEvent> {
        broadcast::channel(1).1
    }
}

#[derive(Default)]
struct Calls {
    calls: Mutex<HashMap<(SessionId, CallId), AuthorizedExecute>>,
}

impl CallStore for Calls {
    fn authorized_execute(
        &self,
        session: SessionId,
        call: CallId,
    ) -> BoxFut<'_, Result<CallLookup, StoreError>> {
        let found = self.calls.lock().unwrap().get(&(session, call)).cloned();
        Box::pin(async move {
            Ok(found.map_or(CallLookup::NotFound, |c| CallLookup::Found(Box::new(c))))
        })
    }
    fn consume_execute(
        &self,
        session: SessionId,
        call: CallId,
        exec: SpawnId,
    ) -> BoxFut<'_, Result<bool, StoreError>> {
        let mut calls = self.calls.lock().unwrap();
        let won = calls.get_mut(&(session, call)).is_some_and(|c| {
            let free = c.consumed_by.is_none();
            if free {
                c.consumed_by = Some(exec);
            }
            free
        });
        Box::pin(async move { Ok(won) })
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

impl Audit {
    fn kinds(&self) -> Vec<&'static str> {
        self.events.lock().unwrap().iter().map(|e| e.kind).collect()
    }
}

struct Context {
    stopped: AtomicBool,
    posture: Mutex<Posture>,
    generation: Mutex<u64>,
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
        self.posture.lock().unwrap().clone()
    }
    fn posture_digest(&self) -> String {
        self.posture().digest().unwrap()
    }
    fn generation(&self) -> GenerationId {
        GenerationId::new(*self.generation.lock().unwrap()).unwrap()
    }
    fn rules(&self) -> ExecRules {
        ExecRules {
            default_profile: ProfileName::new("workspace").unwrap(),
            max: limits(),
            ceiling: limits(),
            max_network: NetworkNeed::Full,
        }
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct World {
    service: ExecService,
    backend: Arc<FakeBackend>,
    calls: Arc<Calls>,
    audit: Arc<Audit>,
    ctx: Arc<Context>,
    root: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn posture(mounts: &[PathBuf]) -> Posture {
    Posture {
        kind: if mounts.is_empty() {
            PostureKind::Disposable
        } else {
            PostureKind::Personal
        },
        boundary: MachineBoundary::Container,
        principal_separation: PrincipalSeparation::Full,
        egress_control: EgressControl::Enforced,
        sandbox_backend: "linux-landlock".into(),
        sandbox_features: std::collections::BTreeSet::default(),
        personal_mounts: mounts.to_vec(),
        cpu_limit_millis: Some(2000),
        memory_limit_bytes: Some(6 << 30),
        degraded: vec![],
        determined_at: "2026-12-03T15:00:00Z".parse().unwrap(),
    }
}

async fn world_with(max_concurrent: usize, backend: Option<Arc<FakeBackend>>) -> World {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    // Not under /tmp: the factory profiles grant /tmp for writing, which
    // must not contain the (Ring 0) state directory of the test layout.
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "exec-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("ws/app")).unwrap();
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
    let backend = backend.unwrap_or_default();
    let calls = Arc::new(Calls::default());
    let audit = Arc::new(Audit::default());
    let ctx = Arc::new(Context {
        stopped: AtomicBool::new(false),
        posture: Mutex::new(posture(&[])),
        generation: Mutex::new(7),
    });
    let config = ExecConfig {
        max_concurrent_exec: max_concurrent,
        max_concurrent_exec_per_session: 4,
        kill_grace: Duration::from_millis(200),
        keepalive: Duration::from_secs(15),
        authorization_ttl: chrono::Duration::seconds(300),
        spill_max_bytes: 1 << 20,
        retention: Duration::from_secs(600),
        spill_dir: root.join("home/cache/exec"),
        inflight_path: root.join("home/kernel/exec/inflight.json"),
        control_socket: paths.control_socket(),
        tool_account: "agent".into(),
        tool_home: root.join("ws/.home"),
        kernel_uid: 950,
    };
    let service = ExecService::open(
        backend.clone(),
        profiles,
        ctx.clone(),
        calls.clone(),
        audit.clone(),
        config,
    )
    .await
    .unwrap();
    World {
        service,
        backend,
        calls,
        audit,
        ctx,
        root,
    }
}

async fn world() -> World {
    world_with(8, None).await
}

fn execute(w: &World, program: &str, args: &[&str]) -> Action {
    Action::Execute {
        program: program.into(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        cwd: w.root.join("ws/app"),
        env: EnvPolicy::Minimal,
        network: NetworkNeed::None,
        write_roots: vec![],
        limits: ExecLimits {
            wall_seconds: 60,
            cpu_seconds: None,
            memory_bytes: Some(1 << 30),
            max_processes: Some(64),
            output_bytes: 1 << 20,
        },
    }
}

fn request(action: Action, call: Option<(SessionId, CallId)>) -> ExecRequest {
    ExecRequest {
        session: call.map(|c| c.0),
        call: call.map(|c| c.1),
        action,
        profile: None,
        stdin: StdinMode::None,
        tty: false,
    }
}

fn authorize(w: &World, action: &Action, decided_at: DateTime<Utc>) -> (SessionId, CallId) {
    let ids = (SessionId::default(), CallId::default());
    let Action::Execute {
        limits,
        network,
        write_roots,
        ..
    } = action
    else {
        panic!()
    };
    w.calls.calls.lock().unwrap().insert(
        ids,
        AuthorizedExecute {
            action: action.clone(),
            constraints: ExecConstraints {
                profile: "workspace".into(),
                limits: limits.clone(),
                network: *network,
                write_roots: write_roots.clone(),
            },
            decided_at,
            envelope_valid: true,
            generation: GenerationId::new(7).unwrap(),
            posture_digest: w.ctx.posture_digest(),
            consumed_by: None,
            granted_personal: vec![],
        },
    );
    ids
}

async fn collect(stream: &mut andromeda_executor::ExecStream) -> Vec<ExecEvent> {
    let mut events = Vec::new();
    while let Some(event) = tokio::time::timeout(Duration::from_secs(10), stream.events.recv())
        .await
        .unwrap()
    {
        let last = matches!(event, ExecEvent::Exit(_));
        events.push(event);
        if last {
            break;
        }
    }
    events
}

fn last_exit(events: &[ExecEvent]) -> &andromeda_executor::api::ExitEvent {
    match events.last() {
        Some(ExecEvent::Exit(exit)) => exit,
        other => panic!("expected exit, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_operator_command_runs_and_is_audited() {
    let w = world().await;
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &["hi"]), None),
        )
        .await
        .unwrap();
    let events = collect(&mut stream).await;
    let kinds: Vec<&str> = events
        .iter()
        .map(|e| match e {
            ExecEvent::Accepted { .. } => "accepted",
            ExecEvent::Started { .. } => "started",
            ExecEvent::Stdout(_) => "stdout",
            ExecEvent::Stderr(_) => "stderr",
            ExecEvent::Keepalive { .. } => "keepalive",
            ExecEvent::Truncated { .. } => "truncated",
            ExecEvent::Exit(_) => "exit",
        })
        .collect();
    assert_eq!(kinds, ["accepted", "started", "stdout", "exit"]);
    let ExecEvent::Started {
        pid,
        attestation,
        audit_seq,
        ..
    } = &events[1]
    else {
        panic!()
    };
    assert_eq!((*pid, *audit_seq), (4242, Some(1)));
    assert_eq!(attestation.backend, "linux-landlock");
    let ExecEvent::Stdout(out) = &events[2] else {
        panic!()
    };
    assert_eq!((out.seq, out.data.as_deref()), (1, Some("hi\n")));
    let exit = last_exit(&events);
    assert_eq!(
        (
            exit.reason,
            exit.exit_code,
            exit.stdout_bytes,
            exit.audit_seq
        ),
        (ExitReason::Exited, Some(0), 3, Some(2))
    );
    assert_eq!(w.audit.kinds(), ["exec.started", "exec.finished"]);
    let started = w.audit.events.lock().unwrap()[0].clone();
    assert_eq!(
        (started.principal, started.summary.as_str()),
        (Principal::Operator, "echo hi")
    );
    assert_eq!(started.data["origin"], "operator");
    assert_eq!(started.data["env_names"].as_array().unwrap().len(), 13);
    // What reached the helper.
    let spawned = w.backend.spawned.lock().unwrap()[0].clone();
    assert_eq!(spawned.profile.as_str(), "workspace");
    assert_eq!(spawned.cwd, w.root.join("ws/app"));
    assert_eq!(spawned.env["ANDROMEDA_EXEC_ID"], stream.id.to_string());
    assert!(spawned.require.landlock && spawned.require.seccomp && spawned.require.cgroup);
}

#[tokio::test]
async fn harness_executions_run_the_stored_action_once() {
    let w = world().await;
    let action = execute(&w, "echo", &["stored"]);
    let ids = authorize(&w, &action, Utc::now());
    let mut stream = w
        .service
        .start(
            ExecOrigin::Authorized {
                session: ids.0,
                call: ids.1,
            },
            request(action.clone(), Some(ids)),
        )
        .await
        .unwrap();
    let events = collect(&mut stream).await;
    assert_eq!(last_exit(&events).reason, ExitReason::Exited);
    assert_eq!(
        w.calls.calls.lock().unwrap()[&ids].consumed_by,
        Some(stream.id)
    );
    // Single use.
    let again = w
        .service
        .start(
            ExecOrigin::Authorized {
                session: ids.0,
                call: ids.1,
            },
            request(action, Some(ids)),
        )
        .await;
    let err = again.err().unwrap();
    assert_eq!(
        (err.status(), err.body().error.as_str()),
        (409, "already_exists")
    );
    assert_eq!(
        w.audit.kinds(),
        ["exec.started", "exec.finished", "exec.rejected"]
    );
}

#[tokio::test]
async fn authorization_failures_use_the_registered_codes() {
    let w = world().await;
    let action = execute(&w, "echo", &["x"]);
    let origin = |ids: (SessionId, CallId)| ExecOrigin::Authorized {
        session: ids.0,
        call: ids.1,
    };
    let check = |err: ExecError, status: u16, code: &str, why: Option<&str>| {
        let body = err.body();
        assert_eq!((err.status(), body.error.as_str()), (status, code), "{err}");
        assert_eq!(body.details.get("why").and_then(|v| v.as_str()), why);
    };
    // Unknown call.
    let unknown = (SessionId::default(), CallId::default());
    check(
        w.service
            .start(origin(unknown), request(action.clone(), Some(unknown)))
            .await
            .err()
            .unwrap(),
        403,
        "exec_not_authorized",
        Some("call_not_found"),
    );
    // One changed argument byte.
    let ids = authorize(&w, &action, Utc::now());
    check(
        w.service
            .start(origin(ids), request(execute(&w, "echo", &["y"]), Some(ids)))
            .await
            .err()
            .unwrap(),
        422,
        "action_mismatch",
        None,
    );
    // Decided six minutes ago.
    let stale = authorize(&w, &action, Utc::now() - chrono::Duration::minutes(6));
    check(
        w.service
            .start(origin(stale), request(action.clone(), Some(stale)))
            .await
            .err()
            .unwrap(),
        422,
        "authorization_stale",
        Some("authorization_stale"),
    );
    // The generation moved on.
    let ids = authorize(&w, &action, Utc::now());
    *w.ctx.generation.lock().unwrap() = 8;
    check(
        w.service
            .start(origin(ids), request(action.clone(), Some(ids)))
            .await
            .err()
            .unwrap(),
        422,
        "authorization_stale",
        Some("envelope_stale"),
    );
    // Harness may not pick a profile.
    let mut picky = request(action, Some(ids));
    picky.profile = Some(ProfileName::new("readonly").unwrap());
    check(
        w.service.start(origin(ids), picky).await.err().unwrap(),
        400,
        "bad_request",
        None,
    );
    assert_eq!(w.audit.kinds(), ["exec.rejected"; 4]);
    // Nothing was consumed or spawned.
    assert!(
        w.calls
            .calls
            .lock()
            .unwrap()
            .values()
            .all(|c| c.consumed_by.is_none())
    );
    assert_eq!(w.backend.spawned.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn stop_sandbox_and_concurrency_refusals() {
    let w = world_with(1, None).await;
    w.ctx.stopped.store(true, Ordering::SeqCst);
    let err = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &[]), None),
        )
        .await
        .err()
        .unwrap();
    assert_eq!((err.status(), err.body().error.as_str()), (503, "stopped"));
    w.ctx.stopped.store(false, Ordering::SeqCst);
    let mut unknown = request(execute(&w, "echo", &[]), None);
    unknown.profile = Some(ProfileName::new("nope").unwrap());
    let err = w
        .service
        .start(ExecOrigin::Operator, unknown)
        .await
        .err()
        .unwrap();
    assert_eq!(
        (
            err.body().error.as_str(),
            err.body().details["profile"].as_str()
        ),
        ("sandbox_unavailable", Some("nope"))
    );
    let mut tty = request(execute(&w, "echo", &[]), None);
    tty.tty = true;
    assert_eq!(
        w.service
            .start(ExecOrigin::Operator, tty)
            .await
            .err()
            .unwrap()
            .status(),
        400
    );
    let mut sleeping = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "sleep", &[]), None),
        )
        .await
        .unwrap();
    let err = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &[]), None),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(
        (err.status(), err.body().details["dimension"].as_str()),
        (429, Some("concurrent_exec"))
    );
    w.service
        .signal(
            sleeping.id,
            Principal::Operator,
            Signal::Kill,
            SignalTarget::Group,
        )
        .await
        .unwrap();
    assert_eq!(
        last_exit(&collect(&mut sleeping).await).reason,
        ExitReason::Killed
    );

    // Without a helper nothing runs.
    let none = ExecService::open(
        Arc::new(NoneBackend::default()),
        ProfileSet::default(),
        w.ctx.clone(),
        w.calls.clone(),
        w.audit.clone(),
        ExecConfig {
            inflight_path: w.root.join("none.json"),
            ..config_like(&w)
        },
    )
    .await
    .unwrap();
    let err = none
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &[]), None),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(err.body().error, "sandbox_unavailable");
}

fn config_like(w: &World) -> ExecConfig {
    ExecConfig {
        max_concurrent_exec: 8,
        max_concurrent_exec_per_session: 4,
        kill_grace: Duration::from_millis(200),
        keepalive: Duration::from_secs(15),
        authorization_ttl: chrono::Duration::seconds(300),
        spill_max_bytes: 1 << 20,
        retention: Duration::from_secs(600),
        spill_dir: w.root.join("spill"),
        inflight_path: w.root.join("inflight.json"),
        control_socket: w.root.join("sock"),
        tool_account: "agent".into(),
        tool_home: w.root.join("ws/.home"),
        kernel_uid: 950,
    }
}

#[tokio::test]
async fn output_over_the_budget_is_truncated_and_spilled() {
    let w = world().await;
    let mut action = execute(&w, "big", &[]);
    if let Action::Execute { limits, .. } = &mut action {
        limits.output_bytes = 10;
    }
    let mut stream = w
        .service
        .start(ExecOrigin::Operator, request(action, None))
        .await
        .unwrap();
    let events = collect(&mut stream).await;
    let truncated = events
        .iter()
        .find_map(|e| match e {
            ExecEvent::Truncated {
                streamed_bytes,
                spill,
                ..
            } => Some((*streamed_bytes, spill.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(truncated.0, 10);
    let spill = truncated.1.unwrap();
    assert_eq!(std::fs::read(&spill.stdout).unwrap(), vec![b'x'; 14]);
    assert_eq!(std::fs::read(&spill.stderr).unwrap(), vec![0xff, 0xfe]);
    let exit = last_exit(&events);
    assert!(exit.truncated);
    assert_eq!(
        (exit.stdout_bytes, exit.stderr_bytes, exit.spill_bytes),
        (24, 2, 16)
    );
}

#[tokio::test]
async fn timeouts_send_term_and_report_timeout() {
    let w = world().await;
    let mut action = execute(&w, "sleep", &[]);
    if let Action::Execute { limits, .. } = &mut action {
        limits.wall_seconds = 1;
    }
    let mut stream = w
        .service
        .start(ExecOrigin::Operator, request(action, None))
        .await
        .unwrap();
    let exit = collect(&mut stream).await;
    let exit = last_exit(&exit);
    assert_eq!(
        (exit.reason, exit.signal.as_deref()),
        (ExitReason::Timeout, Some("TERM"))
    );
}

#[tokio::test]
async fn signals_respect_who_started_the_execution() {
    let w = world().await;
    let mut op = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "sleep", &[]), None),
        )
        .await
        .unwrap();
    // The harness does not even learn that the operator's execution exists.
    let err = w
        .service
        .signal(op.id, Principal::Harness, Signal::Term, SignalTarget::Group)
        .await
        .err()
        .unwrap();
    assert_eq!(err.status(), 404);
    let reply = w
        .service
        .signal(
            op.id,
            Principal::Operator,
            Signal::Term,
            SignalTarget::Group,
        )
        .await
        .unwrap();
    assert!(reply.delivered);
    assert_eq!(
        last_exit(&collect(&mut op).await).reason,
        ExitReason::Signaled
    );
    let after = w
        .service
        .signal(
            op.id,
            Principal::Operator,
            Signal::Term,
            SignalTarget::Group,
        )
        .await
        .unwrap();
    assert_eq!(
        (after.delivered, serde_json::to_value(after.state).unwrap()),
        (false, serde_json::json!("exited"))
    );
    assert_eq!(
        w.service
            .signal(
                SpawnId::new(),
                Principal::Operator,
                Signal::Term,
                SignalTarget::Group
            )
            .await
            .err()
            .unwrap()
            .status(),
        404
    );
}

#[tokio::test]
async fn a_vanished_client_kills_the_execution() {
    let w = world().await;
    let stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "sleep", &[]), None),
        )
        .await
        .unwrap();
    drop(stream);
    for _ in 0..100 {
        if w.audit.kinds().contains(&"exec.finished") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let finished = w
        .audit
        .events
        .lock()
        .unwrap()
        .iter()
        .find(|e| e.kind == "exec.finished")
        .cloned()
        .unwrap();
    assert_eq!(finished.data["reason"], "client_disconnected");
}

/// T02 decided on the predicted attestation: a start that gives less is
/// killed before it is reported as started.
#[tokio::test]
async fn a_start_weaker_than_predicted_is_killed() {
    let w = world().await;
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "weaker", &[]), None),
        )
        .await
        .unwrap();
    let events = collect(&mut stream).await;
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ExecEvent::Started { .. }))
    );
    let exit = last_exit(&events);
    assert_eq!(exit.reason, ExitReason::SpawnFailed);
    let error = exit.error.as_ref().unwrap();
    assert_eq!(
        (error.code.as_str(), error.step.as_deref()),
        ("attestation_mismatch", Some("attestation"))
    );
}

#[tokio::test]
async fn spawn_failures_and_oom_map_to_reasons() {
    let w = world().await;
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "missing", &[]), None),
        )
        .await
        .unwrap();
    let events = collect(&mut stream).await;
    let exit = last_exit(&events);
    assert_eq!(
        (exit.reason, exit.exit_code),
        (ExitReason::SpawnFailed, Some(127))
    );
    assert_eq!(
        exit.error.as_ref().unwrap().step.as_deref(),
        Some("resolve")
    );
    let mut stream = w
        .service
        .start(ExecOrigin::Operator, request(execute(&w, "oom", &[]), None))
        .await
        .unwrap();
    let exit = collect(&mut stream).await;
    assert_eq!(
        (last_exit(&exit).reason, last_exit(&exit).oom_killed),
        (ExitReason::Oom, true)
    );
}

#[tokio::test]
async fn personal_data_is_hidden_unless_granted() {
    let w = world().await;
    let photos = w.root.join("ws/photos");
    let music = w.root.join("music");
    *w.ctx.posture.lock().unwrap() = posture(&[photos.clone(), music.clone()]);
    let action = execute(&w, "echo", &[]);
    let ids = authorize(&w, &action, Utc::now());
    w.calls
        .calls
        .lock()
        .unwrap()
        .get_mut(&ids)
        .unwrap()
        .granted_personal = vec![music];
    let mut stream = w
        .service
        .start(
            ExecOrigin::Authorized {
                session: ids.0,
                call: ids.1,
            },
            request(action, Some(ids)),
        )
        .await
        .unwrap();
    collect(&mut stream).await;
    assert_eq!(
        w.backend.spawned.lock().unwrap()[0].hidden_paths,
        std::slice::from_ref(&photos)
    );
    // A cwd inside hidden personal data is refused.
    let mut inside = execute(&w, "echo", &[]);
    std::fs::create_dir_all(&photos).unwrap();
    if let Action::Execute { cwd, .. } = &mut inside {
        *cwd = photos;
    }
    assert_eq!(
        w.service
            .start(ExecOrigin::Operator, request(inside, None))
            .await
            .err()
            .unwrap()
            .status(),
        400
    );
}

#[tokio::test]
async fn emergency_stop_marks_running_executions_stopped() {
    let w = world().await;
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "sleep", &[]), None),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    w.service.kill_all(&[Account::Tool], true).await.unwrap();
    assert!(w.backend.killed_all.load(Ordering::SeqCst));
    w.service
        .signal(
            stream.id,
            Principal::Operator,
            Signal::Kill,
            SignalTarget::Group,
        )
        .await
        .unwrap();
    assert_eq!(
        last_exit(&collect(&mut stream).await).reason,
        ExitReason::Stopped
    );
}

#[tokio::test]
async fn orphans_from_a_previous_instance_are_settled() {
    let w = world().await;
    let path = w.root.join("home/kernel/exec/inflight.json");
    let orphan = SpawnId::new();
    std::fs::write(&path, serde_json::json!({"schema": 1, "execs": [{"exec": orphan, "principal": "harness", "session": null, "call": null,
        "started_at": "2026-12-03T15:00:00Z", "pid": 9}]}).to_string()).unwrap();
    let audit = Arc::new(Audit::default());
    let profiles = ProfileSet::default();
    let _service = ExecService::open(
        w.backend.clone(),
        profiles,
        w.ctx.clone(),
        w.calls.clone(),
        audit.clone(),
        ExecConfig {
            inflight_path: path.clone(),
            ..config_like(&w)
        },
    )
    .await
    .unwrap();
    let events = audit.events.lock().unwrap().clone();
    assert_eq!(
        (
            events[0].kind,
            events[0].data["reason"].as_str(),
            events[0].data["exec"].as_str()
        ),
        (
            "exec.finished",
            Some("orphaned"),
            Some(orphan.to_string().as_str())
        )
    );
    let left: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(left["execs"], serde_json::json!([]));
}

#[test]
fn wire_format_is_pinned() {
    let id: SpawnId = "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10".parse().unwrap();
    let line = ExecEvent::Keepalive {
        exec: id,
        elapsed_ms: 15000,
    }
    .to_line()
    .unwrap();
    assert_eq!(
        line,
        "{\"event\":\"keepalive\",\"exec\":\"3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10\",\"elapsed_ms\":15000}\n"
    );
    let out = ExecEvent::Stderr(andromeda_executor::api::OutputEvent {
        exec: id,
        seq: 2,
        data: None,
        data_b64: Some("G1szMm0=".into()),
    });
    assert_eq!(
        serde_json::to_value(&out).unwrap(),
        serde_json::json!({"event":"stderr","exec":id,"seq":2,"data_b64":"G1szMm0="})
    );
    let body = serde_json::json!({"session": "7979a783-3202-4c37-81e0-5504bb5f6049", "call": "c1d0b3f4-5e6a-4b7c-8d9e-0f1a2b3c4d5e",
        "action": {"kind":"execute","program":"cargo","args":["test"],"cwd":"/workspace/app","env":{"mode":"minimal"},"network":"none",
                   "write_roots":[],"limits":{"wall_seconds":600,"cpu_seconds":null,"memory_bytes":2_147_483_648_u64,"max_processes":512,"output_bytes":1_048_576}},
        "stdin": "none", "tty": false});
    let parsed: ExecRequest = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), body);
    let mut extra = body.clone();
    extra["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<ExecRequest>(extra).is_err());
    let mut stdin = body;
    stdin["stdin"] = serde_json::json!("pipe");
    assert!(serde_json::from_value::<ExecRequest>(stdin).is_err());
    // The action digest is pinned.
    assert_eq!(action_digest(&parsed.action).unwrap().len(), 64);
}
