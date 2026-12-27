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
use andromeda_executor::api::{ExecEvent, ExecRequest, ExecState, ExitReason, StdinMode};
use andromeda_executor::backend::{BackendError, BoxFut, NoneBackend, SandboxBackend};
use andromeda_executor::profile::builtin::FACTORY;
use andromeda_executor::profile::{PathContext, ProfileSet};
use andromeda_executor::proto::{
    self, Account, Applied, AppliedLandlock, AppliedRlimits, AppliedSeccomp, Exit, ExitUsage,
    HelperCapabilities, HelperMessage, InetRule, KillAllOk, LandlockStatus, LiveSpawn, ProfileName,
    PtySize, Signal, SignalTarget, SpawnFailed, SpawnId, SpawnRequest, Spawned, Started,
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
    /// What the fake helper saw: signals in order, and whether a process
    /// connection was closed by the service.
    log: Arc<FakeLog>,
    /// The helper reports no packet filter in effect (no `NET_ADMIN`).
    no_filter: bool,
}

#[derive(Default)]
struct FakeLog {
    signals: Mutex<Vec<Signal>>,
    closed: AtomicBool,
    /// Terminal input and sizes, in order (T06-18).
    input: Mutex<Vec<u8>>,
    resizes: Mutex<Vec<PtySize>>,
    /// `hangup` messages received.
    hangups: AtomicU64,
}

/// How a fake terminal program treats its input.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reader {
    /// Reads it: every frame is answered `pty_written` and echoed.
    Reads,
    /// Never reads it: nothing is ever answered, as when the terminal's
    /// buffers are full.
    Deaf,
}

/// A terminal program: `prompt`, then every line of input echoed until
/// `exit\r`. Signals end it as for the other programs; a `hangup` is
/// logged, and the program keeps running until a signal, as one that
/// ignores `SIGHUP` until the helper's kill.
async fn terminal(
    id: SpawnId,
    events: &mpsc::Sender<ProcessEvent>,
    control: &mut mpsc::Receiver<ProcessControl>,
    log: &FakeLog,
    prompt: &[u8],
    reader: Reader,
) {
    let _ = events.send(ProcessEvent::Pty(prompt.to_vec())).await;
    loop {
        match control.recv().await {
            Some(ProcessControl::Pty(bytes)) => {
                log.input.lock().unwrap().extend_from_slice(&bytes);
                if reader == Reader::Deaf {
                    continue;
                }
                let len = u32::try_from(bytes.len()).unwrap();
                let _ = events.send(ProcessEvent::PtyWritten(len)).await;
                if bytes == b"exit\r" {
                    let _ = events.send(exit(id, Some(0), None, false)).await;
                    return;
                }
                let _ = events.send(ProcessEvent::Pty(bytes)).await;
            }
            Some(ProcessControl::Resize(size)) => log.resizes.lock().unwrap().push(size),
            Some(ProcessControl::Hangup) => {
                log.hangups.fetch_add(1, Ordering::SeqCst);
            }
            Some(ProcessControl::Signal(signal, _)) => {
                log.signals.lock().unwrap().push(signal);
                let _ = events
                    .send(exit(id, None, Some(signal.as_str()), false))
                    .await;
                return;
            }
            Some(_) => {}
            None => {
                log.closed.store(true, Ordering::SeqCst);
                return;
            }
        }
    }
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
        caps: Vec::new(),
        mount_ns: None,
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

#[allow(clippy::too_many_lines)] // one arm per scripted program
async fn script(
    request: SpawnRequest,
    events: mpsc::Sender<ProcessEvent>,
    mut control: mpsc::Receiver<ProcessControl>,
    log: Arc<FakeLog>,
) {
    let id = request.spawn_id;
    let digest = if request.program == "forged" {
        "f".repeat(64)
    } else {
        request.launch_digest().unwrap()
    };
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
        // The helper could not keep the end of the output.
        "cut" => {
            let _ = events
                .send(ProcessEvent::Stdout(b"the first part".to_vec()))
                .await;
            let _ = events
                .send(ProcessEvent::Rejected(proto::ErrorMessage {
                    code: proto::ErrorCode::OutputDropped,
                    rule: None,
                    message: "dropped".into(),
                }))
                .await;
            let _ = events.send(exit(id, Some(0), None, false)).await;
        }
        "oom" => {
            let _ = events.send(exit(id, None, Some("KILL"), true)).await;
        }
        // More output than any channel holds, then wait for a signal.
        "flood" => {
            let writer = events.clone();
            tokio::spawn(async move {
                for _ in 0..500 {
                    if writer
                        .send(ProcessEvent::Stdout(vec![b'f'; 1024]))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
            wait_for_signal(id, &events, &mut control, &log, false).await;
        }
        // So many full pieces of output, then a normal exit at once.
        "burst" => {
            let pieces: usize = request.args[0].parse().unwrap();
            for _ in 0..pieces {
                let _ = events
                    .send(ProcessEvent::Stdout(vec![b'b'; 16 << 10]))
                    .await;
            }
            let _ = events.send(exit(id, Some(0), None, false)).await;
        }
        // A terminal with more output than is kept for a client, killed.
        "termburst" => {
            for _ in 0..180 {
                let _ = events.send(ProcessEvent::Pty(vec![b'p'; 16 << 10])).await;
            }
            let _ = events.send(exit(id, None, Some("KILL"), false)).await;
        }
        // Prints single bytes, then full pieces, and gives up on a piece
        // that is not taken in half a second, as the helper does after five
        // minutes (T06 §4.3.6).
        "drip" => {
            let taken = async || {
                while events.capacity() < events.max_capacity() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            for _ in 0..1030 {
                let _ = events.send(ProcessEvent::Stdout(vec![b'd'])).await;
            }
            taken().await;
            for _ in 0..4 {
                let piece = ProcessEvent::Stdout(vec![b'e'; 16 << 10]);
                let _ = events.send(piece).await;
                let limit = Duration::from_millis(500);
                if tokio::time::timeout(limit, taken()).await.is_err() {
                    return;
                }
            }
            let _ = events.send(exit(id, Some(0), None, false)).await;
        }
        // Keeps printing past the response budget for a while.
        "chatty" => {
            for _ in 0..20 {
                let _ = events.send(ProcessEvent::Stdout(vec![b'c'; 256])).await;
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            let _ = events.send(exit(id, Some(0), None, false)).await;
        }
        "stubborn" => wait_for_signal(id, &events, &mut control, &log, true).await,
        "term" => terminal(id, &events, &mut control, &log, b"$ ", Reader::Reads).await,
        "deaf" => terminal(id, &events, &mut control, &log, b"$ ", Reader::Deaf).await,
        // A terminal that prints past the response budget at once.
        "termbig" => {
            let prompt = vec![b't'; 24];
            terminal(id, &events, &mut control, &log, &prompt, Reader::Reads).await;
        }
        _ => wait_for_signal(id, &events, &mut control, &log, false).await,
    }
}

/// Wait for TERM or KILL (only KILL when `stubborn`) and exit by it.
async fn wait_for_signal(
    id: SpawnId,
    events: &mpsc::Sender<ProcessEvent>,
    control: &mut mpsc::Receiver<ProcessControl>,
    log: &FakeLog,
    stubborn: bool,
) {
    loop {
        match control.recv().await {
            Some(ProcessControl::Signal(signal, _)) => {
                log.signals.lock().unwrap().push(signal);
                if signal == Signal::Kill || (signal == Signal::Term && !stubborn) {
                    let _ = events
                        .send(exit(id, None, Some(signal.as_str()), false))
                        .await;
                    return;
                }
            }
            Some(_) => {}
            // The connection closed: the helper kills the process.
            None => {
                log.closed.store(true, Ordering::SeqCst);
                return;
            }
        }
    }
}

impl SandboxBackend for FakeBackend {
    fn name(&self) -> String {
        "linux-landlock".into()
    }
    fn capabilities(&self) -> Option<HelperCapabilities> {
        let mut caps = capabilities();
        if self.no_filter {
            caps.egress_filter.installed = false;
        }
        Some(caps)
    }
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        self.spawned.lock().unwrap().push(request.clone());
        Box::pin(async move {
            let (event_tx, events) = mpsc::channel(32);
            let (control, control_rx) = mpsc::channel(32);
            tokio::spawn(script(request, event_tx, control_rx, Arc::clone(&self.log)));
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
                swept_pids: Some(0),
                remaining: Some(0),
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
    stored: Mutex<HashMap<(SessionId, CallId), AuthorizedExecute>>,
    /// Answer every lookup with this instead (`NotAllowed`, `NoExecute`).
    lookup: Mutex<Option<CallLookup>>,
    /// Another execution consumes the call first.
    steal: AtomicBool,
}

impl CallStore for Calls {
    fn authorized_execute(
        &self,
        session: SessionId,
        call: CallId,
    ) -> BoxFut<'_, Result<CallLookup, StoreError>> {
        let found = self.stored.lock().unwrap().get(&(session, call)).cloned();
        let forced = self.lookup.lock().unwrap().clone();
        Box::pin(async move {
            Ok(forced.unwrap_or_else(|| {
                found.map_or(CallLookup::NotFound, |c| CallLookup::Found(Box::new(c)))
            }))
        })
    }
    fn consume_execute(
        &self,
        session: SessionId,
        call: CallId,
        exec: SpawnId,
    ) -> BoxFut<'_, Result<bool, StoreError>> {
        let mut calls = self.stored.lock().unwrap();
        let stolen = self.steal.load(Ordering::SeqCst);
        let won = !stolen
            && calls.get_mut(&(session, call)).is_some_and(|c| {
                let free = c.consumed_by.is_none();
                if free {
                    c.consumed_by = Some(exec);
                }
                free
            });
        // Yield, as a real store's transaction would, so that concurrent
        // requests interleave here.
        Box::pin(async move {
            tokio::task::yield_now().await;
            Ok(won)
        })
    }
}

#[derive(Default)]
struct Audit {
    events: Mutex<Vec<AuditEvent>>,
    seq: AtomicU64,
    /// Refuse records of this kind.
    fail: Mutex<Option<&'static str>>,
}

impl AuditSink for Audit {
    fn append(&self, event: AuditEvent) -> BoxFut<'_, Result<u64, StoreError>> {
        if *self.fail.lock().unwrap() == Some(event.kind) {
            return Box::pin(async { Err(StoreError::Unavailable("disk full".into())) });
        }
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
    /// Put in force right after the next read of the posture: a posture
    /// change that lands while a request is checked.
    after_next_read: Mutex<Option<Posture>>,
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
        let read = self.posture.lock().unwrap().clone();
        if let Some(next) = self.after_next_read.lock().unwrap().take() {
            *self.posture.lock().unwrap() = next;
        }
        read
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
    world_custom(max_concurrent, backend, |_| {}).await
}

async fn world_custom(
    max_concurrent: usize,
    backend: Option<Arc<FakeBackend>>,
    edit: impl FnOnce(&mut ExecConfig),
) -> World {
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
        after_next_read: Mutex::new(None),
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
        spill_retention: Duration::from_secs(24 * 3600),
        spill_gid: None,
        client_stall: Duration::from_secs(120),
        spawn_timeout: Duration::from_secs(30),
        retention: Duration::from_secs(600),
        spill_dir: root.join("home/cache/exec"),
        inflight_path: root.join("home/kernel/exec/inflight.json"),
        control_socket: paths.control_socket(),
        tool_account: "agent".into(),
        tool_home: root.join("ws/.home"),
        tool_uid: None,
        kernel_uid: 950,
        egress: None,
        tools: None,
        tool_run_homes: root.join("homes"),
    };
    std::fs::create_dir_all(root.join("homes")).unwrap();
    // The tool account's home: andromeda-init makes it (release item 57).
    std::fs::create_dir_all(root.join("ws/.home")).unwrap();
    // 0700 whatever the umask: a home its group could write is refused.
    std::fs::set_permissions(
        root.join("ws/.home"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let mut config = config;
    edit(&mut config);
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
        tty_size: None,
    }
}

fn authorize(w: &World, action: &Action, decided_at: DateTime<Utc>) -> (SessionId, CallId) {
    authorize_in(w, SessionId::default(), action, decided_at)
}

fn authorize_in(
    w: &World,
    session: SessionId,
    action: &Action,
    decided_at: DateTime<Utc>,
) -> (SessionId, CallId) {
    let ids = (session, CallId::default());
    let Action::Execute {
        limits,
        network,
        write_roots,
        ..
    } = action
    else {
        panic!()
    };
    w.calls.stored.lock().unwrap().insert(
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
            egress_hosts: vec!["registry.npmjs.org".into()],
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
            ExecEvent::Pty(_) => "pty",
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
        w.calls.stored.lock().unwrap()[&ids].consumed_by,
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
    // Every refusal of a harness execution is audited, the bad request
    // included.
    assert_eq!(w.audit.kinds(), ["exec.rejected"; 5]);
    // Nothing was consumed or spawned.
    assert!(
        w.calls
            .stored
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
    // A terminal is the operator's alone (T06-18).
    let mut tty = request(execute(&w, "echo", &[]), None);
    tty.tty = true;
    assert_eq!(
        w.service
            .start(ExecOrigin::Kernel, tty)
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
        spill_retention: Duration::from_secs(24 * 3600),
        spill_gid: None,
        client_stall: Duration::from_secs(120),
        spawn_timeout: Duration::from_secs(30),
        retention: Duration::from_secs(600),
        spill_dir: w.root.join("spill"),
        inflight_path: w.root.join("inflight.json"),
        control_socket: w.root.join("sock"),
        tool_account: "agent".into(),
        tool_home: w.root.join("ws/.home"),
        tool_uid: None,
        kernel_uid: 950,
        egress: None,
        tools: None,
        tool_run_homes: w.root.join("homes"),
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
    assert_eq!(spill.pty, None);
    assert_eq!(
        std::fs::read(spill.stdout.unwrap()).unwrap(),
        vec![b'x'; 14]
    );
    assert_eq!(
        std::fs::read(spill.stderr.unwrap()).unwrap(),
        vec![0xff, 0xfe]
    );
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
        .stored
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
    // A cwd inside hidden personal data is refused, and the refusal names
    // the mount and the reason: the quick start's `--cwd /workspace` on a
    // workspace that counts as personal data is not a wrong path.
    std::fs::create_dir_all(photos.join("2024")).unwrap();
    for inside_of in [photos.clone(), photos.join("2024")] {
        let mut inside = execute(&w, "echo", &[]);
        if let Action::Execute { cwd, .. } = &mut inside {
            cwd.clone_from(&inside_of);
        }
        let refused = w
            .service
            .start(ExecOrigin::Operator, request(inside, None))
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(refused.status(), 400);
        let andromeda_executor::ExecError::BadRequest(message) = &refused else {
            panic!("{refused:?}");
        };
        let cwd = std::fs::canonicalize(&inside_of).unwrap();
        assert_eq!(
            *message,
            format!(
                "cwd {} is hidden from this command: the mount at {} counts as personal data \
                 (andromeda doctor lists it under Personal)",
                cwd.display(),
                photos.display()
            )
        );
    }
    // A cwd in a deny root that is personal data too keeps the profile's
    // reason: the profile is checked first.
    let lisa = w.root.join("home/lisa");
    std::fs::create_dir_all(&lisa).unwrap();
    *w.ctx.posture.lock().unwrap() = posture(std::slice::from_ref(&lisa));
    let mut denied = execute(&w, "echo", &[]);
    if let Action::Execute { cwd, .. } = &mut denied {
        *cwd = lisa;
    }
    let refused = w
        .service
        .start(ExecOrigin::Operator, request(denied, None))
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(&refused, andromeda_executor::ExecError::BadRequest(m) if m.ends_with("is outside the profile")),
        "{refused:?}"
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

/// T06 §4.14, #349 review: a personal mount that appears ends every
/// execution whose sandbox was decided without it, `posture_changed`.
/// Adversarial: `sleep 3000; cat /mnt/new/*` started before the mount would
/// otherwise read it for its whole wall clock. One decided against the
/// mount goes on, and a re-evaluation that lists only known mounts ends
/// nothing.
#[tokio::test]
async fn a_new_personal_mount_ends_the_executions_that_do_not_hide_it() {
    let w = world().await;
    let photos = w.root.join("photos");
    let music = w.root.join("music");
    *w.ctx.posture.lock().unwrap() = posture(std::slice::from_ref(&photos));
    let sleep = || request(execute(&w, "sleep", &[]), None);
    let mut before = w
        .service
        .start(ExecOrigin::Operator, sleep())
        .await
        .unwrap();
    *w.ctx.posture.lock().unwrap() = posture(&[photos.clone(), music.clone()]);
    let mut after = w
        .service
        .start(ExecOrigin::Operator, sleep())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        w.service
            .posture_changed(std::slice::from_ref(&photos))
            .await,
        0
    );
    assert_eq!(w.service.posture_changed(&[photos, music]).await, 1);
    assert_eq!(
        last_exit(&collect(&mut before).await).reason,
        ExitReason::PostureChanged
    );
    w.service
        .signal(
            after.id,
            Principal::Operator,
            Signal::Kill,
            SignalTarget::Group,
        )
        .await
        .unwrap();
    assert_eq!(
        last_exit(&collect(&mut after).await).reason,
        ExitReason::Killed
    );
}

/// A mount that appears while a request is checked: the request read the
/// posture before it, and `posture_changed` may have run before it was
/// registered, so it is refused rather than started blind to the mount.
#[tokio::test]
async fn a_mount_that_appears_while_a_request_is_checked_refuses_it() {
    let w = world().await;
    let music = w.root.join("music");
    *w.ctx.after_next_read.lock().unwrap() = Some(posture(&[music]));
    let refused = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &[]), None),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(refused.body().error, "posture_violation");
    assert_eq!(w.backend.spawned.lock().unwrap().len(), 0);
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
    assert_eq!(
        action_digest(&parsed.action).unwrap(),
        "633cacadd201ac1d96b02551429d94acaf248629438020a862cc0af1906b0b83"
    );
}

// ---------------------------------------------------------------------------
// Review round: a client that stops reading, keepalives, refusals, storage
// ---------------------------------------------------------------------------

fn with_limits(mut action: Action, wall: u32, output: u64) -> Action {
    if let Action::Execute { limits, .. } = &mut action {
        limits.wall_seconds = wall;
        limits.output_bytes = output;
    }
    action
}

/// Wait until `check` holds, at most 5 s.
async fn eventually(check: impl Fn() -> bool) -> bool {
    for _ in 0..250 {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// Blocker of the #135 review: a client that keeps the stream open but
/// stops reading must not stall the wall clock (or anything else).
#[tokio::test]
async fn a_client_that_stops_reading_cannot_stall_the_wall_clock() {
    let w = world().await;
    let action = with_limits(execute(&w, "flood", &[]), 1, 1 << 20);
    let mut stream = w
        .service
        .start(ExecOrigin::Operator, request(action, None))
        .await
        .unwrap();
    // Read nothing: the TERM of the wall clock must still reach the helper.
    let log = Arc::clone(&w.backend.log);
    assert!(eventually(|| log.signals.lock().unwrap().contains(&Signal::Term)).await);
    let exit = last_exit(&collect(&mut stream).await).clone();
    assert_eq!(exit.reason, ExitReason::Timeout);
}

#[tokio::test]
async fn a_client_stuck_for_client_stall_is_disconnected() {
    let w = world_custom(8, None, |c| c.client_stall = Duration::from_millis(300)).await;
    let _stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "flood", &[]), None),
        )
        .await
        .unwrap();
    let log = Arc::clone(&w.backend.log);
    // The service drops the process connection (the helper kills the
    // process) and records why.
    assert!(eventually(|| log.closed.load(Ordering::SeqCst)).await);
    let audit = Arc::clone(&w.audit);
    assert!(eventually(|| audit.kinds().contains(&"exec.finished")).await);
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

/// A world whose executions may get proxy credentials, and their table.
async fn world_with_egress(
    max_concurrent: usize,
    edit: impl FnOnce(&mut ExecConfig),
) -> (World, Arc<andromeda_executor::egress::CredentialTable>) {
    let table = Arc::new(andromeda_executor::egress::CredentialTable::default());
    let shared = Arc::clone(&table);
    let w = world_custom(max_concurrent, None, move |c| {
        c.egress = Some(andromeda_executor::service::EgressConfig {
            credentials: shared,
            listen: "127.0.0.1:7780".parse().unwrap(),
        });
        edit(c);
    })
    .await;
    (w, table)
}

/// Start `action` for the operator with a proxy credential; whether that
/// credential is still live.
async fn start_proxied(
    w: &World,
    table: &Arc<andromeda_executor::egress::CredentialTable>,
    mut action: Action,
) -> (andromeda_executor::ExecStream, impl Fn() -> bool + use<>) {
    if let Action::Execute { network, .. } = &mut action {
        *network = NetworkNeed::Allowlist;
    }
    let stream = w
        .service
        .start(ExecOrigin::Operator, request(action, None))
        .await
        .unwrap();
    let backend = Arc::clone(&w.backend);
    let find = move |id| {
        let spawned = backend.spawned.lock().unwrap();
        let request = spawned.iter().find(|s| s.spawn_id == id)?;
        let url = request.env["HTTPS_PROXY"].strip_prefix("http://")?;
        let (user, password) = url.split_once('@')?.0.split_once(':')?;
        Some((user.to_owned(), password.to_owned()))
    };
    let id = stream.id;
    assert!(eventually(|| find(id).is_some()).await);
    let (user, password) = find(id).unwrap();
    let table = Arc::clone(table);
    let live = move || table.authenticate(&user, &password).is_some();
    (stream, live)
}

/// T06 §4.9.3, §4.12.7: what a process held goes when it ends, not when a
/// slow client has read its output: the proxy credential and the
/// concurrency slot. The client still gets all of it, and an exit that is
/// the process's own, with the wall clock long past.
#[tokio::test]
async fn a_finished_process_holds_nothing_while_its_output_is_read() {
    let (w, table) = world_with_egress(1, |_| {}).await;
    let burst = || with_limits(execute(&w, "burst", &["12"]), 1, 1 << 20);
    let (mut first, live) = start_proxied(&w, &table, burst()).await;
    // Nothing is read, and 12 pieces are more than the response channel holds.
    assert!(eventually(|| w.audit.kinds().contains(&"exec.finished")).await);
    assert!(eventually(|| !live()).await, "the credential");
    let signalled = w
        .service
        .signal(
            first.id,
            Principal::Operator,
            Signal::Term,
            SignalTarget::Group,
        )
        .await
        .unwrap();
    assert_eq!(
        (signalled.delivered, signalled.state),
        (false, ExecState::Exited)
    );
    let (second, _) = start_proxied(&w, &table, burst()).await;

    // Output that waits is memory: as many executions again may, not more.
    let finished = || {
        w.audit
            .kinds()
            .iter()
            .filter(|k| **k == "exec.finished")
            .count()
    };
    assert!(eventually(|| finished() == 2).await);
    let third = || {
        w.service
            .start(ExecOrigin::Operator, request(burst(), None))
    };
    assert_eq!(third().await.err().map(|e| e.status()), Some(429));
    drop(second);
    let mut again = None;
    for _ in 0..100 {
        again = third().await.ok();
        if again.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(again.is_some(), "a client that left frees its place");

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let events = collect(&mut first).await;
    let exit = last_exit(&events);
    assert_eq!((exit.reason, exit.exit_code), (ExitReason::Exited, Some(0)));
    assert_eq!(exit.stdout_bytes, 12 * (16 << 10));
    let read: usize = events
        .iter()
        .filter_map(|e| match e {
            ExecEvent::Stdout(o) => o.data.as_ref().map(String::len),
            _ => None,
        })
        .sum();
    assert_eq!(read, 12 * (16 << 10));
}

/// A process that is killed with more output on its way than is read ahead:
/// the credential goes with it, by the wall clock or an emergency stop,
/// though the client reads nothing.
#[tokio::test]
async fn a_killed_process_loses_its_credential_whatever_the_client_reads() {
    let (w, table) = world_with_egress(8, |_| {}).await;
    let flood = |wall| with_limits(execute(&w, "burst", &["40"]), wall, 1 << 20);
    let (mut timed, timed_live) = start_proxied(&w, &table, flood(1)).await;
    let (mut stopped, stopped_live) = start_proxied(&w, &table, flood(600)).await;
    assert!(eventually(|| !timed_live()).await, "the wall clock");
    assert!(stopped_live(), "read ahead only so far");
    w.service.kill_all(&[Account::Tool], true).await.unwrap();
    assert!(eventually(|| !stopped_live()).await, "the emergency stop");
    let exit = last_exit(&collect(&mut timed).await).clone();
    assert_eq!(exit.reason, ExitReason::Timeout);
    let exit = last_exit(&collect(&mut stopped).await).clone();
    assert_eq!(exit.reason, ExitReason::Stopped);
}

/// Not even with more output on its way than is kept for a client: what is
/// over goes to the spill file, as over the response budget.
#[tokio::test]
async fn a_killed_process_ends_with_more_output_than_is_kept_for_its_client() {
    let (w, table) = world_with_egress(8, |_| {}).await;
    let action = with_limits(execute(&w, "burst", &["180"]), 1, 8 << 20);
    let (mut stream, live) = start_proxied(&w, &table, action).await;
    assert!(eventually(|| !live()).await, "the wall clock");
    let events = collect(&mut stream).await;
    let exit = last_exit(&events);
    assert_eq!(exit.reason, ExitReason::Timeout);
    assert_eq!(exit.stdout_bytes, 180 * (16 << 10));
    assert!(exit.truncated);
    let read = events.iter().filter_map(|e| match e {
        ExecEvent::Stdout(o) => o.data.as_ref().map(String::len),
        _ => None,
    });
    let read = u64::try_from(read.sum::<usize>()).unwrap();
    assert!(read <= (2 << 20) + (16 << 10) * 10, "{read}");
    assert_eq!(read + exit.spill_bytes, exit.stdout_bytes);
}

/// Output on its way counts for its session too: one that reads nothing
/// leaves the others their places.
#[tokio::test]
async fn one_session_cannot_take_every_place_with_unread_output() {
    let w = world_custom(4, None, |c| c.max_concurrent_exec_per_session = 1).await;
    let action = with_limits(execute(&w, "burst", &["12"]), 600, 1 << 20);
    let session = SessionId::default();
    let start = |n: usize| {
        let (w, action) = (&w, action.clone());
        async move {
            let (_, call) = authorize_in(w, session, &action, Utc::now());
            let origin = ExecOrigin::Authorized { session, call };
            let started = w
                .service
                .start(origin, request(action, Some((session, call))))
                .await;
            let finished = || {
                let kinds = w.audit.kinds();
                kinds.iter().filter(|k| **k == "exec.finished").count()
            };
            assert!(started.is_err() || eventually(|| finished() == n).await);
            started
        }
    };
    let held = (start(1).await.unwrap(), start(2).await.unwrap());
    assert_eq!(start(3).await.err().map(|e| e.status()), Some(429));
    let other = request(execute(&w, "burst", &["1"]), None);
    assert!(w.service.start(ExecOrigin::Operator, other).await.is_ok());
    drop(held);
}

/// The helper gives a frame of a finished process a time limit, on the
/// promise that it is taken however much still waits for a slow client
/// (T06 §4.3.6): with many small events ahead of it, too.
#[tokio::test]
async fn a_frame_is_taken_in_time_from_behind_many_small_events() {
    let w = world_custom(8, None, |c| {
        c.client_stall = Duration::from_millis(200);
        c.keepalive = Duration::from_millis(50);
    })
    .await;
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(with_limits(execute(&w, "drip", &[]), 600, 1 << 20), None),
        )
        .await
        .unwrap();
    // A slow client that never stalls: it is far from the end when the
    // process's own exit is on record.
    for _ in 0..100 {
        assert!(stream.events.recv().await.is_some());
        if w.audit.kinds().contains(&"exec.finished") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let finished = w.audit.events.lock().unwrap().last().cloned().unwrap();
    assert_eq!(finished.kind, "exec.finished");
    assert_eq!(finished.data["reason"], "exited", "{finished:?}");
    let events = collect(&mut stream).await;
    let exit = last_exit(&events);
    assert_eq!(exit.stdout_bytes, 1030 + 4 * (16 << 10));
}

/// Nor may a client that takes an event now and then hold its place with
/// the output of a finished process for good.
#[tokio::test]
async fn delivering_what_a_finished_process_printed_ends() {
    let w = world_custom(8, None, |c| c.client_stall = Duration::from_millis(200)).await;
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(
                with_limits(execute(&w, "burst", &["14"]), 600, 1 << 20),
                None,
            ),
        )
        .await
        .unwrap();
    assert!(eventually(|| w.audit.kinds().contains(&"exec.finished")).await);
    // Five stalls are one second; at this pace the rest takes two.
    let mut last = None;
    while let Some(event) = stream.events.recv().await {
        last = Some(event);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(matches!(last, Some(ExecEvent::Stdout(_))), "{last:?}");
}

/// A client that takes nothing for `client_stall` is given up on once, not
/// once for every event that waits.
#[tokio::test]
async fn a_client_stuck_after_the_exit_is_given_up_on_once() {
    let w = world_custom(8, None, |c| c.client_stall = Duration::from_secs(2)).await;
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(
                with_limits(execute(&w, "burst", &["15"]), 600, 1 << 20),
                None,
            ),
        )
        .await
        .unwrap();
    let given_up = async {
        while !stream.events.is_closed() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    // Five stalls, the limit for all, are ten seconds.
    let one_stall = tokio::time::timeout(Duration::from_secs(8), given_up).await;
    assert!(one_stall.is_ok(), "one stall");
    let events = collect(&mut stream).await;
    assert!(!events.iter().any(|e| matches!(e, ExecEvent::Exit(_))));
    assert!(w.audit.kinds().contains(&"exec.finished"));
}

/// The helper dropped the end of the output (T06 §4.3.6): the client hears
/// `truncated` before the exit, and the exit, which is the process's own,
/// and the audit say so too.
#[tokio::test]
async fn output_the_helper_dropped_counts_as_truncated() {
    let w = world().await;
    let mut stream = w
        .service
        .start(ExecOrigin::Operator, request(execute(&w, "cut", &[]), None))
        .await
        .unwrap();
    let events = collect(&mut stream).await;
    let [
        ..,
        ExecEvent::Stdout(out),
        ExecEvent::Truncated {
            streamed_bytes,
            spill,
            ..
        },
        ExecEvent::Exit(exit),
    ] = events.as_slice()
    else {
        panic!("{events:?}");
    };
    assert_eq!(out.data.as_deref(), Some("the first part"));
    assert_eq!((*streamed_bytes, spill), (14, &None));
    assert_eq!((exit.reason, exit.exit_code), (ExitReason::Exited, Some(0)));
    assert!(exit.truncated && exit.error.is_none(), "{exit:?}");
    let finished = w
        .audit
        .events
        .lock()
        .unwrap()
        .iter()
        .find(|e| e.kind == "exec.finished")
        .cloned()
        .unwrap();
    assert_eq!(finished.data["truncated"], true);
}

/// Keepalives follow what the client received, not what the process
/// printed: after truncation the process still prints, nothing is sent.
#[tokio::test]
async fn keepalives_continue_after_truncation() {
    let w = world_custom(8, None, |c| c.keepalive = Duration::from_millis(100)).await;
    let action = with_limits(execute(&w, "chatty", &[]), 60, 64);
    let mut stream = w
        .service
        .start(ExecOrigin::Operator, request(action, None))
        .await
        .unwrap();
    let events = collect(&mut stream).await;
    let truncated_at = events
        .iter()
        .position(|e| matches!(e, ExecEvent::Truncated { .. }))
        .unwrap();
    assert!(
        events[truncated_at..]
            .iter()
            .any(|e| matches!(e, ExecEvent::Keepalive { .. })),
        "{events:?}"
    );
}

#[tokio::test]
async fn kill_follows_term_after_the_grace_period() {
    let w = world().await;
    let action = with_limits(execute(&w, "stubborn", &[]), 1, 1 << 20);
    let mut stream = w
        .service
        .start(ExecOrigin::Operator, request(action, None))
        .await
        .unwrap();
    let exit = last_exit(&collect(&mut stream).await).clone();
    assert_eq!(exit.reason, ExitReason::Timeout);
    assert_eq!(
        *w.backend.log.signals.lock().unwrap(),
        [Signal::Term, Signal::Kill]
    );
}

#[tokio::test]
async fn closing_the_stream_closes_the_process_connection() {
    let w = world().await;
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "sleep", &[]), None),
        )
        .await
        .unwrap();
    while !matches!(stream.events.recv().await, Some(ExecEvent::Started { .. })) {}
    drop(stream);
    let log = Arc::clone(&w.backend.log);
    assert!(eventually(|| log.closed.load(Ordering::SeqCst)).await);
}

async fn refusal(
    w: &World,
    ids: (SessionId, CallId),
    action: Action,
) -> (u16, String, Option<String>) {
    let err = w
        .service
        .start(
            ExecOrigin::Authorized {
                session: ids.0,
                call: ids.1,
            },
            request(action, Some(ids)),
        )
        .await
        .err()
        .expect("refused");
    let body = err.body();
    let why = body
        .details
        .get("why")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    (err.status(), body.error, why)
}

#[tokio::test]
async fn every_authorization_refusal_has_its_code_and_is_audited() {
    let w = world().await;
    let action = execute(&w, "echo", &["hi"]);
    let ids = authorize(&w, &action, Utc::now());

    *w.calls.lookup.lock().unwrap() = Some(CallLookup::NotAllowed);
    assert_eq!(
        refusal(&w, ids, action.clone()).await,
        (
            403,
            "exec_not_authorized".into(),
            Some("call_not_allowed".into())
        )
    );
    *w.calls.lookup.lock().unwrap() = Some(CallLookup::NoExecute);
    assert_eq!(
        refusal(&w, ids, action.clone()).await,
        (403, "exec_not_authorized".into(), Some("no_execute".into()))
    );
    *w.calls.lookup.lock().unwrap() = None;

    // A call id from another session is not this session's call.
    let other = (SessionId::default(), ids.1);
    assert_eq!(
        refusal(&w, other, action.clone()).await,
        (
            403,
            "exec_not_authorized".into(),
            Some("call_not_found".into())
        )
    );

    // An envelope that no longer holds, and a posture that changed.
    w.calls
        .stored
        .lock()
        .unwrap()
        .get_mut(&ids)
        .unwrap()
        .envelope_valid = false;
    assert_eq!(
        refusal(&w, ids, action.clone()).await,
        (
            422,
            "authorization_stale".into(),
            Some("envelope_stale".into())
        )
    );
    w.calls
        .stored
        .lock()
        .unwrap()
        .get_mut(&ids)
        .unwrap()
        .envelope_valid = true;
    *w.ctx.posture.lock().unwrap() = posture(&[w.root.join("ws/app/mnt")]);
    assert_eq!(
        refusal(&w, ids, action.clone()).await,
        (
            422,
            "authorization_stale".into(),
            Some("envelope_stale".into())
        )
    );
    *w.ctx.posture.lock().unwrap() = posture(&[]);

    // Another execution consumed the call between the check and the use.
    w.calls.steal.store(true, Ordering::SeqCst);
    assert_eq!(refusal(&w, ids, action.clone()).await.1, "already_exists");
    w.calls.steal.store(false, Ordering::SeqCst);

    // Refusals after the authorization check are audited too.
    let mut outside = action.clone();
    if let Action::Execute { cwd, .. } = &mut outside {
        *cwd = w.root.join("home/kernel");
    }
    let ids2 = authorize(&w, &outside, Utc::now());
    assert_eq!(refusal(&w, ids2, outside).await.0, 400);
    let rejected = w
        .audit
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == "exec.rejected")
        .count();
    assert_eq!(rejected, 7);
}

#[tokio::test]
async fn session_and_call_must_match_the_origin() {
    let w = world().await;
    let ids = (SessionId::default(), CallId::default());
    let err = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &[]), Some(ids)),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(err.status(), 400);
}

/// Requests arriving together cannot both take the last slot.
#[tokio::test]
async fn concurrency_slots_are_reserved_when_checked() {
    let w = world_with(1, None).await;
    let a = execute(&w, "sleep", &[]);
    let b = execute(&w, "sleep", &["2"]);
    let ia = authorize(&w, &a, Utc::now());
    let ib = authorize(&w, &b, Utc::now());
    let start = |ids: (SessionId, CallId), action: Action| {
        w.service.start(
            ExecOrigin::Authorized {
                session: ids.0,
                call: ids.1,
            },
            request(action, Some(ids)),
        )
    };
    let (ra, rb) = tokio::join!(start(ia, a), start(ib, b));
    let refused: Vec<u16> = [&ra, &rb]
        .iter()
        .filter_map(|r| r.as_ref().err().map(ExecError::status))
        .collect();
    assert_eq!(refused, [429]);
}

#[tokio::test]
async fn no_process_runs_without_its_started_record() {
    let w = world().await;
    *w.audit.fail.lock().unwrap() = Some("exec.started");
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "sleep", &[]), None),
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
    assert_eq!(
        (exit.reason, exit.error.as_ref().map(|e| e.code.as_str())),
        (ExitReason::SpawnFailed, Some("storage_unavailable"))
    );
    let log = Arc::clone(&w.backend.log);
    assert!(eventually(|| log.closed.load(Ordering::SeqCst)).await);

    // A refusal whose record cannot be written is storage_unavailable.
    *w.audit.fail.lock().unwrap() = Some("exec.rejected");
    let action = execute(&w, "echo", &[]);
    *w.calls.lookup.lock().unwrap() = Some(CallLookup::NoExecute);
    let ids = authorize(&w, &action, Utc::now());
    assert_eq!(refusal(&w, ids, action).await.0, 503);
}

#[tokio::test]
async fn an_unfinished_record_keeps_the_execution_in_flight() {
    let w = world().await;
    *w.audit.fail.lock().unwrap() = Some("exec.finished");
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &["x"]), None),
        )
        .await
        .unwrap();
    let exit = last_exit(&collect(&mut stream).await).clone();
    assert_eq!(
        exit.error.map(|e| e.code),
        Some("storage_unavailable".into())
    );
    let table: serde_json::Value = serde_json::from_slice(
        &std::fs::read(w.root.join("home/kernel/exec/inflight.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(table["execs"][0]["exec"], serde_json::json!(exit.exec));
}

#[tokio::test]
async fn an_unreadable_inflight_table_is_kept_and_reported() {
    let w = world().await;
    let path = w.root.join("garbled.json");
    std::fs::write(&path, b"{not json").unwrap();
    let audit = Arc::new(Audit::default());
    ExecService::open(
        w.backend.clone(),
        ProfileSet::default(),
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
    assert_eq!(events[0].data["error"]["code"], "inflight_unreadable");
    let kept = std::fs::read_dir(&w.root).unwrap().flatten().any(|e| {
        e.file_name()
            .to_string_lossy()
            .starts_with("garbled.json.unreadable-")
    });
    assert!(kept);
}

#[tokio::test]
async fn a_forged_launch_digest_ends_the_execution() {
    let w = world().await;
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "forged", &[]), None),
        )
        .await
        .unwrap();
    let events = collect(&mut stream).await;
    let exit = last_exit(&events);
    assert_eq!(
        (exit.reason, exit.error.as_ref().map(|e| e.code.as_str())),
        (ExitReason::SpawnFailed, Some("launch_digest_mismatch"))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn spills_get_the_harness_group_and_expire() {
    use std::os::unix::fs::MetadataExt;
    let gid = std::fs::metadata(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
        .gid();
    let w = world_custom(8, None, |c| {
        c.spill_gid = Some(gid);
        c.spill_retention = Duration::from_secs(3600);
    })
    .await;
    let action = with_limits(execute(&w, "big", &[]), 60, 10);
    let mut stream = w
        .service
        .start(ExecOrigin::Operator, request(action, None))
        .await
        .unwrap();
    let events = collect(&mut stream).await;
    let spill = events
        .iter()
        .find_map(|e| match e {
            ExecEvent::Truncated { spill, .. } => spill.clone(),
            _ => None,
        })
        .unwrap();
    let meta = std::fs::metadata(spill.stdout.as_ref().unwrap()).unwrap();
    assert_eq!((meta.gid(), meta.mode() & 0o777), (gid, 0o640));
    // An old spill directory goes when the service opens.
    let spill_dir = w.root.join("home/cache/exec");
    let old = spill_dir.join("old");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::File::open(&old)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    ExecService::open(
        w.backend.clone(),
        ProfileSet::default(),
        w.ctx.clone(),
        w.calls.clone(),
        Arc::new(Audit::default()),
        ExecConfig {
            spill_dir: spill_dir.clone(),
            spill_retention: Duration::from_secs(3600),
            ..config_like(&w)
        },
    )
    .await
    .unwrap();
    assert!(!old.exists());
    assert!(spill.stdout.unwrap().exists());
}

/// Every wire shape of `/v2/exec` and `/signal`, byte for byte (00 §8).
#[allow(clippy::too_many_lines)] // one literal per wire shape
fn every_wire_line() -> Vec<String> {
    use andromeda_executor::api::{
        ExecState, ExitError, ExitEvent, LimitMechanism, LimitsApplied, NetworkEnforcement,
        OutputEvent, SignalBody, SignalResponse, SpillPaths,
    };
    let id: SpawnId = "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10".parse().unwrap();
    let at: DateTime<Utc> = "2026-12-03T15:00:00Z".parse().unwrap();
    let attestation = andromeda_core::IsolationAttestation {
        level: andromeda_core::IsolationLevel::Sandbox,
        features: [
            andromeda_core::SandboxFeature::UidSeparation,
            andromeda_core::SandboxFeature::NoNewPrivs,
            andromeda_core::SandboxFeature::Rlimits,
        ]
        .into_iter()
        .collect(),
        boundary: MachineBoundary::Container,
        backend: "linux-uid".into(),
    };
    let events = [
        ExecEvent::Accepted {
            exec: id,
            profile: ProfileName::new("workspace").unwrap(),
            account: Account::Tool,
            network: NetworkNeed::None,
        },
        ExecEvent::Started {
            exec: id,
            pid: 4242,
            program: "/usr/bin/cargo".into(),
            started_at: at,
            attestation,
            network_enforcement: NetworkEnforcement::Kernel,
            limits_applied: LimitsApplied {
                memory: LimitMechanism::Cgroup,
                processes: LimitMechanism::Cgroup,
                cpu_seconds: Some(60),
            },
            tty: None,
            audit_seq: Some(7),
        },
        ExecEvent::Stdout(OutputEvent {
            exec: id,
            seq: 1,
            data: Some("ok\n".into()),
            data_b64: None,
        }),
        ExecEvent::Truncated {
            exec: id,
            streamed_bytes: 1_048_576,
            spill: Some(SpillPaths {
                stdout: Some("/var/lib/andromeda/cache/exec/x/stdout".into()),
                stderr: Some("/var/lib/andromeda/cache/exec/x/stderr".into()),
                pty: None,
            }),
        },
        ExecEvent::Exit(Box::new(ExitEvent {
            exec: id,
            reason: ExitReason::SpawnFailed,
            exit_code: Some(125),
            signal: None,
            wall_ms: 12,
            cpu_user_ms: None,
            cpu_sys_ms: None,
            memory_peak_bytes: None,
            oom_killed: false,
            leftovers_killed: 0,
            stdout_bytes: 0,
            stderr_bytes: 0,
            pty_bytes: None,
            truncated: false,
            spill_bytes: 0,
            spill_dropped_bytes: 0,
            error: Some(ExitError {
                code: "spawn_failed".into(),
                step: Some("chdir".into()),
                message: "no such directory".into(),
            }),
            audit_seq: Some(8),
        })),
    ];
    let mut lines: Vec<String> = events.iter().map(|e| e.to_line().unwrap()).collect();
    let body: SignalBody = serde_json::from_str(r#"{"signal":"TERM"}"#).unwrap();
    lines.push(serde_json::to_string(&body).unwrap());
    lines.push(
        serde_json::to_string(&SignalResponse {
            exec: id,
            delivered: true,
            state: ExecState::Running,
        })
        .unwrap(),
    );
    lines.push(
        serde_json::to_string(
            &ExecError::AuthorizationStale {
                why: "envelope_stale",
            }
            .body(),
        )
        .unwrap(),
    );
    lines.extend(terminal_wire_lines(id, at));
    lines
}

/// The terminal's wire shapes (T06-18): `started` with its size, `pty`
/// output, the one spill file, `pty_bytes`, and the `/resize` body.
fn terminal_wire_lines(id: SpawnId, at: DateTime<Utc>) -> Vec<String> {
    use andromeda_executor::api::{
        ExitEvent, LimitMechanism, LimitsApplied, NetworkEnforcement, OutputEvent, SpillPaths,
    };
    let events = [
        ExecEvent::Started {
            exec: id,
            pid: 4243,
            program: "/usr/bin/bash".into(),
            started_at: at,
            attestation: andromeda_core::IsolationAttestation {
                level: andromeda_core::IsolationLevel::Sandbox,
                features: [andromeda_core::SandboxFeature::UidSeparation]
                    .into_iter()
                    .collect(),
                boundary: MachineBoundary::Container,
                backend: "linux-uid".into(),
            },
            network_enforcement: NetworkEnforcement::Kernel,
            limits_applied: LimitsApplied {
                memory: LimitMechanism::Cgroup,
                processes: LimitMechanism::Cgroup,
                cpu_seconds: None,
            },
            tty: Some(PtySize::new(24, 80).unwrap()),
            audit_seq: Some(9),
        },
        ExecEvent::Pty(OutputEvent {
            exec: id,
            seq: 1,
            data: Some("$ \u{1b}[1mls\u{1b}[0m\r\n".into()),
            data_b64: None,
        }),
        ExecEvent::Truncated {
            exec: id,
            streamed_bytes: 1_048_576,
            spill: Some(SpillPaths {
                stdout: None,
                stderr: None,
                pty: Some("/var/lib/andromeda/cache/exec/x/pty".into()),
            }),
        },
        ExecEvent::Exit(Box::new(ExitEvent {
            exec: id,
            reason: ExitReason::Exited,
            exit_code: Some(0),
            signal: None,
            wall_ms: 61_000,
            cpu_user_ms: Some(40),
            cpu_sys_ms: Some(20),
            memory_peak_bytes: Some(4_194_304),
            oom_killed: false,
            leftovers_killed: 0,
            stdout_bytes: 0,
            stderr_bytes: 0,
            pty_bytes: Some(1_050_000),
            truncated: true,
            spill_bytes: 1424,
            spill_dropped_bytes: 0,
            error: None,
            audit_seq: Some(10),
        })),
    ];
    let mut lines: Vec<String> = events.iter().map(|e| e.to_line().unwrap()).collect();
    let resize: PtySize = serde_json::from_str(r#"{"rows":50,"cols":132}"#).unwrap();
    lines.push(serde_json::to_string(&resize).unwrap());
    lines
}

#[test]
fn every_wire_shape_matches_the_golden_file() {
    let golden = include_str!("golden/exec_wire.ndjson");
    let lines: Vec<String> = every_wire_line()
        .iter()
        .map(|l| l.trim_end().to_owned())
        .collect();
    assert_eq!(lines, golden.lines().collect::<Vec<_>>());
}

/// The audit records of one execution carry these fields (T06 §4.14).
#[tokio::test]
async fn audit_records_have_a_fixed_shape() {
    let w = world().await;
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &["x"]), None),
        )
        .await
        .unwrap();
    collect(&mut stream).await;
    let keys = |kind: &str| -> Vec<String> {
        let events = w.audit.events.lock().unwrap();
        let data = &events.iter().find(|e| e.kind == kind).unwrap().data;
        let mut keys: Vec<String> = data.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(
        keys("exec.started"),
        [
            "account",
            "action_digest",
            "argc",
            "args_digest",
            "argv_preview",
            "attestation",
            "call",
            "cwd",
            "env_names",
            "env_policy",
            "exec",
            "launch_digest",
            "limits",
            "limits_applied",
            "network",
            "origin",
            "pid",
            "profile",
            "program",
            "program_resolved",
            "session",
            "spawn_ms",
            "tty",
            "write_roots"
        ]
    );
    assert_eq!(
        keys("exec.finished"),
        [
            "call",
            "cpu_sys_ms",
            "cpu_user_ms",
            "duration_ms",
            "egress",
            "error",
            "exec",
            "exit_code",
            "leftovers_killed",
            "memory_peak_bytes",
            "oom_killed",
            "reason",
            "session",
            "signal",
            "spill_bytes",
            "spill_dropped_bytes",
            "stderr_bytes",
            "stdout_bytes",
            "truncated",
            "wall_ms"
        ]
    );
    // The key a viewer sees (T03 §4.4.4), beside the wire's name for it.
    let events = w.audit.events.lock().unwrap();
    let finished = &events
        .iter()
        .find(|e| e.kind == "exec.finished")
        .unwrap()
        .data;
    assert!(finished["duration_ms"].is_u64(), "{finished}");
    assert_eq!(finished["duration_ms"], finished["wall_ms"]);
}

/// The #146 review: a personal posture without a mount list (the mount
/// table could not be read, or the posture is forced) hides nothing, so a
/// start is not attested `PersonalDataHidden`. The prediction T02 decided
/// on must not promise it either, or every execution would end in
/// `attestation_mismatch`: with T07 still claiming the feature and without.
#[tokio::test]
async fn a_personal_posture_without_mounts_starts_without_hiding() {
    use andromeda_core::SandboxFeature;
    let hidden = SandboxFeature::PersonalDataHidden;
    for claimed in [true, false] {
        let w = world().await;
        {
            let mut posture = w.ctx.posture.lock().unwrap();
            posture.kind = PostureKind::Personal;
            posture.personal_mounts.clear();
            if claimed {
                posture.sandbox_features.insert(hidden);
            }
        }
        let predicted = w
            .service
            .predicted_attestation(&ProfileName::new("workspace").unwrap());
        assert!(!predicted.features.contains(&hidden), "claimed {claimed}");
        let mut stream = w
            .service
            .start(
                ExecOrigin::Operator,
                request(execute(&w, "echo", &["hi"]), None),
            )
            .await
            .unwrap();
        let events = collect(&mut stream).await;
        let Some(ExecEvent::Started { attestation, .. }) = events
            .iter()
            .find(|e| matches!(e, ExecEvent::Started { .. }))
        else {
            panic!("did not start: {:?}", last_exit(&events).error);
        };
        assert!(!attestation.features.contains(&hidden));
        assert_eq!(last_exit(&events).exit_code, Some(0));
    }
}

/// `allowlist` and `full` executions get a proxy credential of their own:
/// the envelope's hosts for an authorized `allowlist`, any host for
/// `full`; it is void once the process ends (T06 §4.9.3).
#[tokio::test]
async fn proxied_executions_get_a_credential_that_dies_with_them() {
    use andromeda_executor::egress::{CredentialTable, EgressGrant};
    let table = Arc::new(CredentialTable::default());
    let shared = Arc::clone(&table);
    let w = world_custom(8, None, move |c| {
        c.egress = Some(andromeda_executor::service::EgressConfig {
            credentials: shared,
            listen: "127.0.0.1:7780".parse().unwrap(),
        });
    })
    .await;
    let mut action = execute(&w, "sleep", &[]);
    if let Action::Execute { network, .. } = &mut action {
        *network = NetworkNeed::Allowlist;
    }
    let ids = authorize(&w, &action, Utc::now());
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
    while !matches!(stream.events.recv().await, Some(ExecEvent::Started { .. })) {}
    let spawned = w.backend.spawned.lock().unwrap().last().cloned().unwrap();
    let url = spawned.env["HTTPS_PROXY"].clone();
    assert_eq!(spawned.env["http_proxy"], url);
    let rest = url.strip_prefix("http://").unwrap();
    let (user, rest) = rest.split_once(':').unwrap();
    let (password, listen) = rest.split_once('@').unwrap();
    assert_eq!(
        (user, listen),
        (
            format!("exec-{}", spawned.spawn_id).as_str(),
            "127.0.0.1:7780"
        )
    );
    let holder = table.authenticate(user, password).unwrap();
    assert_eq!(
        holder.grant,
        EgressGrant::Hosts(vec!["registry.npmjs.org".into()])
    );
    w.service
        .signal(
            spawned.spawn_id,
            Principal::Harness,
            Signal::Term,
            SignalTarget::Group,
        )
        .await
        .unwrap();
    collect(&mut stream).await;
    assert!(table.authenticate(user, password).is_none());
    let finished = w
        .audit
        .events
        .lock()
        .unwrap()
        .iter()
        .find(|e| e.kind == "exec.finished")
        .cloned()
        .unwrap();
    assert_eq!(
        finished.data["egress"],
        serde_json::json!({"connections": 0, "bytes": 0, "denied": 0})
    );
    // `exec.started` counts the snapshot's hosts (#158 review: always 0).
    let started = w.audit.events.lock().unwrap()[0].clone();
    assert_eq!(started.data["network"]["allow_hosts"], serde_json::json!(1));

    // `none` gets no proxy variables; `full` gets a credential for any host.
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &[]), None),
        )
        .await
        .unwrap();
    collect(&mut stream).await;
    let spawned = w.backend.spawned.lock().unwrap().last().cloned().unwrap();
    assert!(!spawned.env.contains_key("HTTPS_PROXY"));
}

/// The #158 review, minor 3: `full` gets a credential for any host and an
/// operator's `allowlist` one decided live; a start refused after its
/// credential was issued (the call was consumed in the meantime) leaves no
/// live credential behind.
#[tokio::test]
async fn credentials_follow_the_need_and_die_with_a_refused_start() {
    use andromeda_executor::egress::{CredentialTable, EgressGrant};
    let table = Arc::new(CredentialTable::default());
    let shared = Arc::clone(&table);
    let w = world_custom(8, None, move |c| {
        c.egress = Some(andromeda_executor::service::EgressConfig {
            credentials: shared,
            listen: "127.0.0.1:7780".parse().unwrap(),
        });
    })
    .await;
    for (need, grant, allow_hosts) in [
        (NetworkNeed::Full, EgressGrant::Any, serde_json::Value::Null),
        (
            NetworkNeed::Allowlist,
            EgressGrant::Live,
            serde_json::Value::Null,
        ),
    ] {
        let mut action = execute(&w, "sleep", &[]);
        if let Action::Execute { network, .. } = &mut action {
            *network = need;
        }
        let mut stream = w
            .service
            .start(ExecOrigin::Operator, request(action, None))
            .await
            .unwrap();
        while !matches!(stream.events.recv().await, Some(ExecEvent::Started { .. })) {}
        let spawned = w.backend.spawned.lock().unwrap().last().cloned().unwrap();
        let url = spawned.env["HTTPS_PROXY"].clone();
        let rest = url.strip_prefix("http://").unwrap();
        let (user, rest) = rest.split_once(':').unwrap();
        let (password, _) = rest.split_once('@').unwrap();
        assert_eq!(table.authenticate(user, password).unwrap().grant, grant);
        let started = w
            .audit
            .events
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|e| e.kind == "exec.started")
            .cloned()
            .unwrap();
        assert_eq!(
            started.data["network"]["allow_hosts"], allow_hosts,
            "{need:?}"
        );
        w.service
            .signal(
                spawned.spawn_id,
                Principal::Operator,
                Signal::Term,
                SignalTarget::Group,
            )
            .await
            .unwrap();
        collect(&mut stream).await;
        assert!(table.authenticate(user, password).is_none(), "{need:?}");
    }
    assert_eq!(table.live_count(), 0);

    let mut action = execute(&w, "sleep", &[]);
    if let Action::Execute { network, .. } = &mut action {
        *network = NetworkNeed::Allowlist;
    }
    let ids = authorize(&w, &action, Utc::now());
    w.calls.steal.store(true, Ordering::SeqCst);
    let refused = w
        .service
        .start(
            ExecOrigin::Authorized {
                session: ids.0,
                call: ids.1,
            },
            request(action, Some(ids)),
        )
        .await;
    w.calls.steal.store(false, Ordering::SeqCst);
    assert!(refused.is_err());
    assert_eq!(table.live_count(), 0, "the issued credential was revoked");
}

/// A8, second half (T06 §6; untested until the #159 review): a `cwd` that
/// is a link in the workspace to `LISA_HOME` or the kernel directory is
/// resolved first and refused as outside the profile (400), like the
/// directory itself.
#[tokio::test]
async fn a_cwd_linked_into_a_deny_root_is_refused() {
    let w = world().await;
    std::fs::create_dir_all(w.root.join("home/lisa")).unwrap();
    for (link, target) in [("l", "home/lisa"), ("k", "home/kernel")] {
        let at = w.root.join("ws/app").join(link);
        std::os::unix::fs::symlink(w.root.join(target), &at).unwrap();
        let mut action = execute(&w, "pwd", &[]);
        if let Action::Execute { cwd, .. } = &mut action {
            *cwd = at;
        }
        let refused = w
            .service
            .start(ExecOrigin::Operator, request(action, None))
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(
            matches!(&refused, andromeda_executor::ExecError::BadRequest(m) if m.contains("outside the profile")),
            "{link}: {refused:?}"
        );
    }
    assert!(w.backend.spawned.lock().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Terminals (T06-18)
// ---------------------------------------------------------------------------

fn tty_request(w: &World, program: &str, size: Option<PtySize>) -> ExecRequest {
    let mut r = request(execute(w, program, &[]), None);
    r.tty = true;
    r.tty_size = size;
    r
}

/// The next event that is not a keepalive.
async fn next_event(stream: &mut andromeda_executor::ExecStream) -> ExecEvent {
    loop {
        let event = tokio::time::timeout(Duration::from_secs(10), stream.events.recv())
            .await
            .unwrap()
            .unwrap();
        if !matches!(event, ExecEvent::Keepalive { .. }) {
            return event;
        }
    }
}

/// An operator's terminal: the helper gets one terminal of the requested
/// size for all three streams, its output comes back as `pty` events,
/// keyboard input and a resize reach the helper in order, `started` and
/// `exec.started` say so, and the exit counts `pty_bytes`.
#[tokio::test]
async fn an_operator_terminal_carries_input_resize_and_output() {
    let w = world().await;
    let size = PtySize::new(30, 100).unwrap();
    let mut stream = w
        .service
        .start(ExecOrigin::Operator, tty_request(&w, "term", Some(size)))
        .await
        .unwrap();
    let id = stream.id;
    assert!(matches!(
        next_event(&mut stream).await,
        ExecEvent::Accepted { .. }
    ));
    let ExecEvent::Started { tty, .. } = next_event(&mut stream).await else {
        panic!("started")
    };
    assert_eq!(tty, Some(size));
    let ExecEvent::Pty(prompt) = next_event(&mut stream).await else {
        panic!("prompt")
    };
    assert_eq!((prompt.seq, prompt.data.as_deref()), (1, Some("$ ")));

    let new_size = PtySize::new(40, 120).unwrap();
    let answer = w
        .service
        .resize(id, Principal::Operator, new_size)
        .await
        .unwrap();
    assert!(answer.delivered);
    let answer = w
        .service
        .input(id, Principal::Operator, b"ls\r".to_vec())
        .await
        .unwrap();
    assert!(answer.delivered);
    let ExecEvent::Pty(echo) = next_event(&mut stream).await else {
        panic!("echo")
    };
    assert_eq!(echo.data.as_deref(), Some("ls\r"));
    w.service
        .input(id, Principal::Operator, b"exit\r".to_vec())
        .await
        .unwrap();
    let ExecEvent::Exit(exit) = next_event(&mut stream).await else {
        panic!("exit")
    };
    assert_eq!(exit.exit_code, Some(0));
    assert_eq!(
        (exit.pty_bytes, exit.stdout_bytes, exit.stderr_bytes),
        (Some(5), 0, 0)
    );
    assert_eq!(*w.backend.log.input.lock().unwrap(), b"ls\rexit\r");
    assert_eq!(*w.backend.log.resizes.lock().unwrap(), [new_size]);

    let spawned = w.backend.spawned.lock().unwrap()[0].clone();
    assert_eq!(
        spawned.stdio,
        andromeda_executor::proto::StdioPlan::pty(size)
    );
    assert_eq!(
        spawned.on_disconnect,
        andromeda_executor::proto::OnDisconnect::Kill
    );
    let events = w.audit.events.lock().unwrap().clone();
    let started = events.iter().find(|e| e.kind == "exec.started").unwrap();
    assert_eq!(started.data["tty"], true);
    let finished = events.iter().find(|e| e.kind == "exec.finished").unwrap();
    assert_eq!(finished.data["pty_bytes"], 5);

    // Once it ended, input is not delivered.
    let late = w
        .service
        .input(id, Principal::Operator, b"x".to_vec())
        .await
        .unwrap();
    assert_eq!(
        (late.delivered, late.state),
        (false, andromeda_executor::api::ExecState::Exited)
    );
}

/// D7: only the operator gets a terminal. The harness's request is refused
/// (and audited, as every refusal of a harness execution), so is the
/// kernel's, and a size without `tty`. Without a size the terminal is
/// 24×80. Pipe executions' output, spill and audit stay as they were.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn only_the_operator_gets_a_terminal() {
    let w = world().await;
    let action = execute(&w, "echo", &["x"]);
    let ids = authorize(&w, &action, Utc::now());
    let mut harness = request(action, Some(ids));
    harness.tty = true;
    let refused = w
        .service
        .start(
            ExecOrigin::Authorized {
                session: ids.0,
                call: ids.1,
            },
            harness,
        )
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(&refused, ExecError::BadRequest(m) if m.contains("operator")),
        "{refused:?}"
    );
    assert_eq!(w.audit.kinds(), ["exec.rejected"]);
    let refused = w
        .service
        .start(ExecOrigin::Kernel, tty_request(&w, "term", None))
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(refused, ExecError::BadRequest(_)), "{refused:?}");
    let mut sized = request(execute(&w, "echo", &["x"]), None);
    sized.tty_size = Some(PtySize::new(24, 80).unwrap());
    let refused = w
        .service
        .start(ExecOrigin::Operator, sized)
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(&refused, ExecError::BadRequest(m) if m.contains("tty_size")),
        "{refused:?}"
    );
    assert!(w.backend.spawned.lock().unwrap().is_empty());

    let mut stream = w
        .service
        .start(ExecOrigin::Operator, tty_request(&w, "term", None))
        .await
        .unwrap();
    let id = stream.id;
    assert!(matches!(
        next_event(&mut stream).await,
        ExecEvent::Accepted { .. }
    ));
    assert!(matches!(
        next_event(&mut stream).await,
        ExecEvent::Started {
            tty: Some(PtySize { rows: 24, cols: 80 }),
            ..
        }
    ));
    assert_eq!(
        w.backend.spawned.lock().unwrap()[0].stdio.terminal(),
        Some(PtySize::new(24, 80).unwrap())
    );
    // Only the operator reaches the terminal; others do not learn it
    // exists. Unknown ids, oversized input and bad sizes are refused.
    for by in [Principal::Harness, Principal::Kernel] {
        let err = w.service.input(id, by, b"x".to_vec()).await.unwrap_err();
        assert!(matches!(err, ExecError::NotFound), "{by:?}: {err:?}");
        let err = w
            .service
            .resize(id, by, PtySize::new(1, 1).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::NotFound), "{by:?}: {err:?}");
    }
    let err = w
        .service
        .input(SpawnId::new(), Principal::Operator, b"x".to_vec())
        .await
        .unwrap_err();
    assert!(matches!(err, ExecError::NotFound));
    let err = w
        .service
        .input(
            id,
            Principal::Operator,
            vec![b'x'; andromeda_executor::api::MAX_INPUT_BYTES + 1],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ExecError::BadRequest(_)));
    let err = w
        .service
        .resize(id, Principal::Operator, PtySize { rows: 0, cols: 80 })
        .await
        .unwrap_err();
    assert!(matches!(err, ExecError::BadRequest(_)));
    w.service
        .signal(id, Principal::Operator, Signal::Term, SignalTarget::Group)
        .await
        .unwrap();
    let events = collect(&mut stream).await;
    assert_eq!(last_exit(&events).signal.as_deref(), Some("TERM"));

    // A pipe execution has no terminal to type into.
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "sleepy", &[]), None),
        )
        .await
        .unwrap();
    let id = stream.id;
    let err = w
        .service
        .input(id, Principal::Operator, b"x".to_vec())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ExecError::BadRequest(m) if m.contains("no terminal")),
        "{err:?}"
    );
    w.service
        .signal(id, Principal::Operator, Signal::Kill, SignalTarget::Group)
        .await
        .unwrap();
    let events = collect(&mut stream).await;
    assert!(!events.iter().any(|e| matches!(e, ExecEvent::Pty(_))));
    assert_eq!(last_exit(&events).pty_bytes, None);
    let started = w
        .audit
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == "exec.started")
        .map(|e| e.data["tty"].clone())
        .collect::<Vec<_>>();
    assert_eq!(started, [serde_json::json!(true), serde_json::json!(false)]);
}

/// A killed terminal's output past what is kept for the client is spilled,
/// but that is no hangup: the exit says it was killed.
#[tokio::test]
async fn a_killed_terminal_is_not_over_its_output_limit() {
    let w = world().await;
    let action = with_limits(execute(&w, "termburst", &[]), 600, 8 << 20);
    let mut r = request(action, None);
    r.tty = true;
    let mut stream = w.service.start(ExecOrigin::Operator, r).await.unwrap();
    w.service
        .signal(
            stream.id,
            Principal::Operator,
            Signal::Kill,
            SignalTarget::Group,
        )
        .await
        .unwrap();
    assert!(eventually(|| w.audit.kinds().contains(&"exec.finished")).await);
    let exit = last_exit(&collect(&mut stream).await).clone();
    assert_eq!((exit.reason, exit.truncated), (ExitReason::Killed, true));
    assert_eq!(exit.pty_bytes, Some(180 * (16 << 10)));
}

/// A terminal's output past the budget goes to one spill file, `pty`, and
/// the terminal is hung up there (#204 review): the operator would type
/// into a terminal they no longer see. Input from then on is not
/// delivered, and the exit says `output_limit`.
#[tokio::test]
async fn terminal_output_spills_to_one_file() {
    let w = world().await;
    let mut action = execute(&w, "termbig", &[]);
    if let Action::Execute { limits, .. } = &mut action {
        limits.output_bytes = 10;
    }
    let mut r = request(action, None);
    r.tty = true;
    let mut stream = w.service.start(ExecOrigin::Operator, r).await.unwrap();
    let id = stream.id;
    let mut events = Vec::new();
    loop {
        let event = next_event(&mut stream).await;
        let truncated = matches!(event, ExecEvent::Truncated { .. });
        events.push(event);
        if truncated {
            break;
        }
    }
    let log = Arc::clone(&w.backend.log);
    assert!(eventually(|| log.hangups.load(Ordering::SeqCst) == 1).await);
    // Hung up but still running (the program ignores SIGHUP until the
    // helper's kill): the input is refused, not queued.
    let late = w
        .service
        .input(id, Principal::Operator, b"ls\r".to_vec())
        .await
        .unwrap();
    assert_eq!(
        (late.delivered, late.state),
        (false, andromeda_executor::api::ExecState::Running)
    );
    assert!(w.backend.log.input.lock().unwrap().is_empty());
    w.service
        .signal(id, Principal::Operator, Signal::Kill, SignalTarget::Group)
        .await
        .unwrap();
    events.extend(collect(&mut stream).await);
    let shown: String = events
        .iter()
        .filter_map(|e| match e {
            ExecEvent::Pty(out) => out.data.clone(),
            _ => None,
        })
        .collect();
    assert_eq!(shown, "t".repeat(10));
    let spill = events
        .iter()
        .find_map(|e| match e {
            ExecEvent::Truncated { spill, .. } => spill.clone(),
            _ => None,
        })
        .unwrap();
    assert_eq!((spill.stdout.as_ref(), spill.stderr.as_ref()), (None, None));
    assert_eq!(std::fs::read(spill.pty.unwrap()).unwrap(), vec![b't'; 14]);
    let exit = last_exit(&events);
    assert_eq!(
        (exit.pty_bytes, exit.spill_bytes, exit.truncated),
        (Some(24), 14, true)
    );
    assert_eq!(exit.reason, ExitReason::OutputLimit);
    assert_eq!(w.backend.log.hangups.load(Ordering::SeqCst), 1);
    let finished = w.audit.events.lock().unwrap().clone();
    let finished = finished.iter().find(|e| e.kind == "exec.finished").unwrap();
    assert_eq!(finished.data["reason"], "output_limit");
}

/// `/stdin` answers only once the helper wrote the input to the terminal
/// (`pty_written`; #202, #204 reviews). For a program that does not read:
/// the call waits, the next caller waits behind it (one frame unanswered
/// at a time), while `/resize` and `/signal` still get through; when the
/// execution ends both calls answer `delivered: false`.
#[tokio::test]
async fn terminal_input_is_answered_once_written() {
    let w = world().await;
    let mut stream = w
        .service
        .start(ExecOrigin::Operator, tty_request(&w, "deaf", None))
        .await
        .unwrap();
    let id = stream.id;
    while !matches!(next_event(&mut stream).await, ExecEvent::Pty(_)) {}
    let service = Arc::new(w.service.clone());
    let typed = |bytes: &'static [u8]| {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .input(id, Principal::Operator, bytes.to_vec())
                .await
                .unwrap()
        })
    };
    let first = typed(b"first\r");
    let log = Arc::clone(&w.backend.log);
    assert!(eventually(|| *log.input.lock().unwrap() == b"first\r").await);
    let second = typed(b"second\r");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!first.is_finished() && !second.is_finished());
    // The second frame never left the service: one is unanswered.
    assert_eq!(*w.backend.log.input.lock().unwrap(), b"first\r");
    let size = PtySize::new(40, 120).unwrap();
    assert!(
        w.service
            .resize(id, Principal::Operator, size)
            .await
            .unwrap()
            .delivered
    );
    assert!(eventually(|| *log.resizes.lock().unwrap() == [size]).await);
    assert!(
        w.service
            .signal(id, Principal::Operator, Signal::Term, SignalTarget::Group)
            .await
            .unwrap()
            .delivered
    );
    let exit = last_exit(&collect(&mut stream).await).clone();
    assert_eq!(exit.signal.as_deref(), Some("TERM"));
    for call in [first, second] {
        let answer = tokio::time::timeout(Duration::from_secs(5), call)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (answer.delivered, answer.state),
            (false, andromeda_executor::api::ExecState::Exited)
        );
    }
    assert_eq!(*w.backend.log.input.lock().unwrap(), b"first\r");
}

/// #204 re-review: a `/stdin` call dropped while it waits (the HTTP
/// client went away, its request timed out) keeps its turn until the
/// helper answers its frame. The next call still waits, and no second frame
/// reaches the helper, which would refuse a fifth unanswered one and end
/// the session.
#[tokio::test]
async fn a_dropped_input_call_keeps_its_turn_until_answered() {
    let w = world().await;
    let mut stream = w
        .service
        .start(ExecOrigin::Operator, tty_request(&w, "deaf", None))
        .await
        .unwrap();
    let id = stream.id;
    while !matches!(next_event(&mut stream).await, ExecEvent::Pty(_)) {}
    let service = Arc::new(w.service.clone());
    let typed = |bytes: &'static [u8]| {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            service
                .input(id, Principal::Operator, bytes.to_vec())
                .await
                .unwrap()
        })
    };
    let log = Arc::clone(&w.backend.log);
    let first = typed(b"first\r");
    assert!(eventually(|| *log.input.lock().unwrap() == b"first\r").await);
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let second = typed(b"second\r");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!second.is_finished());
    assert_eq!(*log.input.lock().unwrap(), b"first\r");
    assert!(
        w.service
            .signal(id, Principal::Operator, Signal::Term, SignalTarget::Group)
            .await
            .unwrap()
            .delivered
    );
    let exit = last_exit(&collect(&mut stream).await).clone();
    assert_eq!(exit.signal.as_deref(), Some("TERM"));
    let answer = tokio::time::timeout(Duration::from_secs(5), second)
        .await
        .unwrap()
        .unwrap();
    assert!(!answer.delivered);
    assert_eq!(*log.input.lock().unwrap(), b"first\r");
}

/// `tty_size` decodes only with rows and cols in 1..=4096.
#[test]
fn a_terminal_size_outside_its_range_does_not_decode() {
    let action = Action::Execute {
        program: "bash".into(),
        args: vec![],
        cwd: "/workspace".into(),
        env: EnvPolicy::Minimal,
        network: NetworkNeed::None,
        write_roots: vec![],
        limits: ExecLimits {
            wall_seconds: 60,
            cpu_seconds: None,
            memory_bytes: None,
            max_processes: None,
            output_bytes: 1 << 20,
        },
    };
    let mut value = serde_json::to_value(request(action, None)).unwrap();
    assert!(value.get("tty_size").is_none());
    value["tty"] = serde_json::json!(true);
    value["tty_size"] = serde_json::json!({"rows": 24, "cols": 80});
    let decoded: ExecRequest = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(decoded.tty_size, Some(PtySize::new(24, 80).unwrap()));
    for bad in [
        serde_json::json!({"rows": 0, "cols": 80}),
        serde_json::json!({"rows": 24, "cols": 4097}),
        serde_json::json!({"rows": 24}),
        serde_json::json!({"rows": 24, "cols": 80, "x": 1}),
    ] {
        value["tty_size"] = bad.clone();
        assert!(
            serde_json::from_value::<ExecRequest>(value.clone()).is_err(),
            "{bad}"
        );
    }
}

// ---------------------------------------------------------------------------
// The root apt channel (T06 §4.4.3)
// ---------------------------------------------------------------------------

mod apt {
    use super::*;
    use andromeda_executor::api::AptEvent;
    use andromeda_executor::egress::{CredentialTable, EgressStats};
    use andromeda_executor::proto::{
        AptDone, AptOperation, AptOutcome, AptPhase, AptPhaseStarted, AptRequest,
        PackageManagerMode, PackageManagerReport,
    };
    use andromeda_executor::service::{AptDiff, AptPurpose, AptRun, EgressConfig, PackageEgress};

    /// Plays the helper for apt runs: every phase of the operation runs as
    /// promised (or, for `weak`, without its capability record).
    struct AptBackend {
        report: PackageManagerReport,
        weak: bool,
        requests: Mutex<Vec<AptRequest>>,
        /// Whether the credential still authenticated when the install
        /// phase was reported.
        live_at_install: Arc<Mutex<Option<bool>>>,
        table: Arc<CredentialTable>,
    }

    fn apt_applied(request: &AptRequest, weak: bool) -> Box<Applied> {
        Box::new(Applied {
            spawn_id: request.spawn_id,
            launch_digest: request.launch_digest().unwrap(),
            program_resolved: "/usr/bin/apt-get".into(),
            uid: 0,
            gid: 0,
            groups: vec![],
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
            caps: if weak {
                vec![]
            } else {
                ["chown", "dac_override", "fowner", "fsetid", "setfcap"]
                    .map(str::to_owned)
                    .to_vec()
            },
            mount_ns: None,
        })
    }

    fn authenticates(table: &CredentialTable, request: &AptRequest) -> bool {
        let Some(url) = &request.proxy else {
            return false;
        };
        let rest = url.strip_prefix("http://").unwrap();
        let (user, rest) = rest.split_once(':').unwrap();
        let (password, _) = rest.split_once('@').unwrap();
        table.authenticate(user, password).is_some()
    }

    impl SandboxBackend for AptBackend {
        fn name(&self) -> String {
            "linux-landlock".into()
        }
        fn capabilities(&self) -> Option<HelperCapabilities> {
            let mut caps = capabilities();
            caps.root_package_manager = self.report;
            Some(caps)
        }
        fn spawn(&self, _: SpawnRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
            Box::pin(async { Err(BackendError::Unavailable) })
        }
        fn apt(&self, request: AptRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
            self.requests.lock().unwrap().push(request.clone());
            let (event_tx, events) = mpsc::channel(32);
            let (control, control_rx) = mpsc::channel::<ProcessControl>(32);
            let (weak, table, live) = (
                self.weak,
                Arc::clone(&self.table),
                Arc::clone(&self.live_at_install),
            );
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
                    if *phase == AptPhase::Install {
                        // The service has seen `preflight` by now.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        *live.lock().unwrap() = Some(authenticates(&table, &request));
                    }
                    let _ = event_tx
                        .send(ProcessEvent::AptPhase(AptPhaseStarted {
                            spawn_id: request.spawn_id,
                            phase: *phase,
                            pid: 77,
                            applied: apt_applied(&request, weak),
                        }))
                        .await;
                }
                let _ = event_tx
                    .send(ProcessEvent::Stdout(b"Setting up jq\n".to_vec()))
                    .await;
                let _ = event_tx
                    .send(ProcessEvent::AptDone(Box::new(AptDone {
                        spawn_id: request.spawn_id,
                        outcome: AptOutcome::Succeeded,
                        phase: phases.last().copied(),
                        exit_code: Some(0),
                        signal: None,
                        usage: ExitUsage {
                            cpu_user_ms: None,
                            cpu_sys_ms: None,
                            memory_peak_bytes: None,
                        },
                        oom_kill: false,
                        leftovers_killed: 0,
                        backstop: false,
                        refused: vec![],
                        integrity: vec![],
                        audited: vec![],
                        new_privileged: vec![],
                        inventory_truncated: false,
                        // Passed through as the worker found it (D4).
                        read_only_anchor: vec!["/etc/apt".into()],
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
        fn kill_all(
            &self,
            _: Vec<Account>,
            _: bool,
        ) -> BoxFut<'_, Result<KillAllOk, BackendError>> {
            Box::pin(async { Err(BackendError::Unavailable) })
        }
        fn unblock(&self, _: Vec<Account>) -> BoxFut<'_, Result<(), BackendError>> {
            Box::pin(async { Ok(()) })
        }
        fn subscribe(&self) -> broadcast::Receiver<ControlEvent> {
            broadcast::channel(1).1
        }
    }

    struct AptWorld {
        w: World,
        backend: Arc<AptBackend>,
    }

    async fn apt_world(mode: PackageManagerMode, available: bool, egress: bool) -> AptWorld {
        apt_world_weak(mode, available, egress, false).await
    }

    async fn apt_world_weak(
        mode: PackageManagerMode,
        available: bool,
        egress: bool,
        weak: bool,
    ) -> AptWorld {
        let table = Arc::new(CredentialTable::default());
        let config_table = Arc::clone(&table);
        let w = world_custom(8, None, move |c| {
            if egress {
                c.egress = Some(EgressConfig {
                    credentials: config_table,
                    listen: "127.0.0.1:7780".parse().unwrap(),
                });
            }
        })
        .await;
        let backend = Arc::new(AptBackend {
            report: PackageManagerReport {
                mode,
                available,
                anchors: andromeda_executor::proto::AnchorMode::Detection,
                withdrawn: None,
            },
            weak,
            requests: Mutex::new(vec![]),
            live_at_install: Arc::new(Mutex::new(None)),
            table,
        });
        w.service.replace_backend(backend.clone());
        AptWorld { w, backend }
    }

    fn os_packages() -> PackageEgress {
        PackageEgress {
            hosts: vec!["deb.debian.org".into(), "security.debian.org".into()],
            ports: vec![80, 443],
        }
    }

    fn run(operation: AptOperation, packages: &[&str], approved: AptDiff) -> AptRun {
        AptRun {
            operation,
            packages: packages.iter().map(|p| (*p).to_owned()).collect(),
            approved,
            egress: os_packages(),
            wall_seconds: 900,
        }
    }

    fn diff(install: &[&str], remove: &[&str]) -> AptDiff {
        AptDiff {
            install: install.iter().map(|p| (*p).to_owned()).collect(),
            remove: remove.iter().map(|p| (*p).to_owned()).collect(),
            change: "chg-0007".into(),
            generation: 7,
            purpose: AptPurpose::Apply,
        }
    }

    fn undo(install: &[&str]) -> AptDiff {
        AptDiff {
            purpose: AptPurpose::Undo,
            ..diff(install, &["vim"])
        }
    }

    async fn events(stream: &mut andromeda_executor::service::AptStream) -> Vec<AptEvent> {
        let mut out = Vec::new();
        while let Some(event) = tokio::time::timeout(Duration::from_secs(10), stream.events.recv())
            .await
            .unwrap()
        {
            let last = matches!(event, AptEvent::Exit(_));
            out.push(event);
            if last {
                break;
            }
        }
        out
    }

    /// The gating rule of T06 §4.4.3: `auto` follows the posture, `on`
    /// does not, `off` and an unavailable channel refuse with their own
    /// code; `privileged_executor()` says the same.
    #[tokio::test]
    async fn runs_follow_the_mode_and_the_posture() {
        let install = run(AptOperation::Install, &["jq"], diff(&["jq"], &[]));
        let personal = posture(&[PathBuf::from("/home/alice")]);

        let a = apt_world(PackageManagerMode::Auto, true, true).await;
        assert!(a.w.service.privileged_executor());
        assert!(a.w.service.apt(&install).is_ok());
        *a.w.ctx.posture.lock().unwrap() = personal.clone();
        assert!(!a.w.service.privileged_executor());
        let err = a.w.service.apt(&install).unwrap_err();
        assert!(matches!(err, ExecError::PostureViolation(_)), "{err}");
        assert_eq!(err.body().error, "posture_violation");

        let on = apt_world(PackageManagerMode::On, true, true).await;
        *on.w.ctx.posture.lock().unwrap() = personal;
        assert!(on.w.service.privileged_executor());
        let mut stream = on.w.service.apt(&install).unwrap();
        events(&mut stream).await;
        // The posture's personal mounts are hidden from the run.
        assert_eq!(
            on.backend.requests.lock().unwrap()[0].hidden_paths,
            [PathBuf::from("/home/alice")]
        );

        for (mode, available) in [
            (PackageManagerMode::Off, false),
            (PackageManagerMode::On, false),
            (PackageManagerMode::Auto, false),
        ] {
            let x = apt_world(mode, available, true).await;
            assert!(!x.w.service.privileged_executor());
            let err = x.w.service.apt(&install).unwrap_err();
            assert!(matches!(err, ExecError::PackageManagerUnavailable), "{err}");
            assert_eq!(
                (err.status(), err.body().error.as_str()),
                (503, "package_manager_unavailable")
            );
        }
        // Without the proxy only `remove` can run.
        let x = apt_world(PackageManagerMode::On, true, false).await;
        assert!(matches!(
            x.w.service.apt(&install),
            Err(ExecError::PackageManagerUnavailable)
        ));
        assert!(
            x.w.service
                .apt(&run(AptOperation::Remove, &["jq"], diff(&[], &["jq"])))
                .is_ok()
        );
    }

    /// Names must be exactly the approved change for that operation.
    #[tokio::test]
    async fn only_the_approved_names_run() {
        let a = apt_world(PackageManagerMode::On, true, true).await;
        for bad in [
            run(AptOperation::Install, &["jq"], diff(&["jq", "curl"], &[])),
            run(AptOperation::Install, &["jq", "curl"], diff(&["jq"], &[])),
            run(AptOperation::Install, &["jq", "jq"], diff(&["jq"], &[])),
            run(AptOperation::Install, &["jq"], diff(&[], &["jq"])),
            run(AptOperation::Remove, &["jq"], diff(&["jq"], &[])),
            run(AptOperation::Update, &["jq"], diff(&["jq"], &[])),
            run(AptOperation::Install, &["jq-"], diff(&["jq-"], &[])),
        ] {
            let err = a.w.service.apt(&bad).unwrap_err();
            assert!(matches!(err, ExecError::BadRequest(_)), "{bad:?}: {err}");
        }
        assert!(a.backend.requests.lock().unwrap().is_empty());
        let mut stream =
            a.w.service
                .apt(&run(
                    AptOperation::Install,
                    &["curl", "jq"],
                    diff(&["jq", "curl"], &["vim"]),
                ))
                .unwrap();
        events(&mut stream).await;
    }

    /// A run streams its phases and output, is audited like `exec.*`, and
    /// its credential (`apt-<id>`, the `os_packages` hosts and ports) reaches
    /// apt only through the request's proxy and dies before the install
    /// phase.
    #[tokio::test]
    async fn a_run_streams_is_audited_and_revokes_its_credential() {
        let a = apt_world(PackageManagerMode::Auto, true, true).await;
        let mut stream =
            a.w.service
                .apt(&run(AptOperation::Install, &["jq"], diff(&["jq"], &[])))
                .unwrap();
        let id = stream.id;
        let got = events(&mut stream).await;
        let kinds: Vec<String> = got
            .iter()
            .map(|e| {
                serde_json::to_value(e).unwrap()["event"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            kinds,
            ["accepted", "phase", "phase", "phase", "stdout", "exit"]
        );
        let AptEvent::Exit(exit) = got.last().unwrap() else {
            panic!()
        };
        assert_eq!(exit.outcome, AptOutcome::Succeeded);
        assert!(exit.audit_seq.is_some());
        assert_eq!(exit.read_only_anchor, ["/etc/apt"]);
        let request = a.backend.requests.lock().unwrap()[0].clone();
        assert_eq!(request.spawn_id, id);
        let proxy = request.proxy.clone().unwrap();
        assert!(
            proxy.starts_with(&format!("http://apt-{id}:")) && proxy.ends_with("@127.0.0.1:7780"),
            "{proxy}"
        );
        assert_eq!(*a.backend.live_at_install.lock().unwrap(), Some(false));
        assert!(!authenticates(&a.backend.table, &request));
        let audit = a.w.audit.events.lock().unwrap().clone();
        let started = audit.iter().find(|e| e.kind == "exec.started").unwrap();
        let finished = audit.iter().find(|e| e.kind == "exec.finished").unwrap();
        for record in [started, finished] {
            assert_eq!(record.principal, Principal::Kernel);
            assert_eq!(record.data["kind"], "apt");
            assert_eq!(record.data["origin"], "kernel");
            assert_eq!(record.data["exec"], serde_json::json!(id));
            // The approval the run carries out (#187 review).
            assert_eq!(
                record.data["approval"],
                serde_json::json!({"change": "chg-0007", "generation": 7, "purpose": "apply"})
            );
        }
        assert_eq!(started.data["packages"], serde_json::json!(["jq"]));
        assert_eq!(finished.data["outcome"], "succeeded");
        assert!(finished.data["duration_ms"].is_u64());
        assert_eq!(finished.data["duration_ms"], finished.data["wall_ms"]);
        assert_eq!(
            finished.data["read_only_anchor"],
            serde_json::json!(["/etc/apt"])
        );
        assert_eq!(
            serde_json::from_value::<EgressStats>(finished.data["egress"].clone()).unwrap(),
            EgressStats::default()
        );
        // One run at a time.
        let again =
            a.w.service
                .apt(&run(AptOperation::Install, &["jq"], diff(&["jq"], &[])));
        assert!(again.is_ok(), "the first run has ended");
    }

    /// An undo removes only what its approved change installed, and its
    /// audit records say it is an undo (#225 NOTE: it was audited as an
    /// approved removal).
    #[tokio::test]
    async fn an_undo_removes_only_what_its_change_installed_and_says_so() {
        let a = apt_world(PackageManagerMode::On, true, true).await;
        for bad in [
            // Not one of the change's installs: one of its removals, or none.
            run(AptOperation::Remove, &["vim"], undo(&["jq"])),
            run(AptOperation::Remove, &["curl"], undo(&["jq"])),
            run(AptOperation::Remove, &["jq", "curl"], undo(&["jq"])),
            // Nothing, a name twice, or not a removal.
            run(AptOperation::Remove, &[], undo(&["jq"])),
            run(AptOperation::Remove, &["jq", "jq"], undo(&["jq"])),
            run(AptOperation::Install, &["jq"], undo(&["jq"])),
            run(AptOperation::Update, &[], undo(&["jq"])),
        ] {
            let err = a.w.service.apt(&bad).unwrap_err();
            assert!(matches!(err, ExecError::BadRequest(_)), "{bad:?}: {err}");
        }
        let mut approved = undo(&["jq"]);
        approved.change.clear();
        let err =
            a.w.service
                .apt(&run(AptOperation::Remove, &["jq"], approved))
                .unwrap_err();
        assert!(matches!(err, ExecError::BadRequest(_)), "{err}");
        assert!(a.backend.requests.lock().unwrap().is_empty());

        // Some of the installs, in any order.
        let mut stream =
            a.w.service
                .apt(&run(AptOperation::Remove, &["curl"], undo(&["jq", "curl"])))
                .unwrap();
        events(&mut stream).await;
        let audit = a.w.audit.events.lock().unwrap().clone();
        for kind in ["exec.started", "exec.finished"] {
            let record = audit.iter().find(|e| e.kind == kind).unwrap();
            assert_eq!(
                record.data["approval"],
                serde_json::json!({"change": "chg-0007", "generation": 7, "purpose": "undo"}),
                "{kind}"
            );
            assert_eq!(record.data["operation"], "remove");
        }
    }

    /// The #187 review, minor 8: an install or remove that names no
    /// approved change is refused before anything runs.
    #[tokio::test]
    async fn an_install_without_its_approval_is_refused() {
        let a = apt_world(PackageManagerMode::On, true, true).await;
        let mut approved = diff(&["jq"], &[]);
        approved.change.clear();
        let refused =
            a.w.service
                .apt(&run(AptOperation::Install, &["jq"], approved))
                .map(|_| ())
                .unwrap_err();
        assert!(matches!(refused, ExecError::BadRequest(_)), "{refused:?}");
        assert!(a.backend.requests.lock().unwrap().is_empty());
    }

    /// A phase that did not run as the channel promises ends the run.
    #[tokio::test]
    async fn a_phase_without_its_restrictions_ends_the_run() {
        let a = apt_world_weak(PackageManagerMode::On, true, true, true).await;
        let mut stream =
            a.w.service
                .apt(&run(AptOperation::Update, &[], diff(&[], &[])))
                .unwrap();
        let got = events(&mut stream).await;
        let AptEvent::Exit(exit) = got.last().unwrap() else {
            panic!()
        };
        assert_eq!(exit.outcome, AptOutcome::Failed);
        assert_eq!(exit.error.as_ref().unwrap().code, "attestation_mismatch");
        assert!(!got.iter().any(|e| matches!(e, AptEvent::Phase { .. })));
    }
}

/// A fake `ToolLookup`: `program` is the tool's entry; `broken` makes
/// every lookup an error (an unreadable manifest).
struct FakeTools {
    program: String,
    broken: bool,
    asked: std::sync::Mutex<Vec<String>>,
    /// The generation each lookup named.
    generations: std::sync::Mutex<Vec<GenerationId>>,
    /// The working directory a tool's own run uses (the workspace).
    cwd: std::sync::Mutex<PathBuf>,
}

impl andromeda_executor::ToolLookup for FakeTools {
    fn tool(
        &self,
        program: &Path,
        generation: GenerationId,
    ) -> Result<Option<andromeda_executor::ToolExec>, String> {
        self.asked
            .lock()
            .unwrap()
            .push(program.to_string_lossy().into_owned());
        self.generations.lock().unwrap().push(generation);
        if self.broken {
            return Err("tool.toml does not parse".into());
        }
        Ok(
            (program == Path::new(&self.program)).then(|| andromeda_executor::ToolExec {
                hosts: vec!["api.example.test".into(), ".cdn.example.test".into()],
                // Sealed copy of the entry; the fake backend runs `sleep`-like
                // for any program it does not script.
                sealed_program: PathBuf::from("/home/harness.d/000002/tools/hello/run"),
                argv: vec!["run".into(), "--quiet".into()],
                cwd: self.cwd.lock().unwrap().clone(),
            }),
        )
    }
}

/// One authorized `allowlist` execution of `program args` under a world
/// with `tools`; what was spawned, and the grant its credential holds
/// (`None`: no credential).
async fn tool_run(
    tools: Arc<FakeTools>,
    program: &str,
    args: &[&str],
    origin_operator: bool,
) -> (
    andromeda_executor::proto::SpawnRequest,
    Option<andromeda_executor::egress::EgressGrant>,
) {
    tool_run_with(
        tools,
        program,
        args,
        origin_operator,
        NetworkNeed::Allowlist,
    )
    .await
    .unwrap()
}

/// As [`tool_run`], with the run's network; `Err` when the start is
/// refused.
async fn tool_run_with(
    tools: Arc<FakeTools>,
    program: &str,
    args: &[&str],
    origin_operator: bool,
    need: NetworkNeed,
) -> Result<
    (
        andromeda_executor::proto::SpawnRequest,
        Option<andromeda_executor::egress::EgressGrant>,
    ),
    ExecError,
> {
    tool_run_shaped(tools, program, args, origin_operator, need, |_| {}, |_| {})
        .await
        .map(|(spawned, grant, _)| (spawned, grant))
}

/// As [`tool_run_with`]; the tool's working directory is the action's as
/// built, then `shape` may change the action (its environment, its
/// working directory) before it is authorized, and `config` the service's.
/// Also returns the world, still alive.
async fn tool_run_shaped(
    tools: Arc<FakeTools>,
    program: &str,
    args: &[&str],
    origin_operator: bool,
    need: NetworkNeed,
    shape: impl FnOnce(&mut Action),
    config: impl FnOnce(&mut ExecConfig) + Send + 'static,
) -> Result<
    (
        andromeda_executor::proto::SpawnRequest,
        Option<andromeda_executor::egress::EgressGrant>,
        World,
    ),
    ExecError,
> {
    tool_run_while(
        tools,
        program,
        args,
        origin_operator,
        need,
        shape,
        config,
        |_, _| {},
    )
    .await
}

/// As [`tool_run_shaped`], calling `during` while the process runs.
#[allow(clippy::too_many_arguments)]
async fn tool_run_while(
    tools: Arc<FakeTools>,
    program: &str,
    args: &[&str],
    origin_operator: bool,
    need: NetworkNeed,
    shape: impl FnOnce(&mut Action),
    config: impl FnOnce(&mut ExecConfig) + Send + 'static,
    during: impl FnOnce(&andromeda_executor::proto::SpawnRequest, &World),
) -> Result<
    (
        andromeda_executor::proto::SpawnRequest,
        Option<andromeda_executor::egress::EgressGrant>,
        World,
    ),
    ExecError,
> {
    use andromeda_executor::egress::CredentialTable;
    let fake = Arc::clone(&tools);
    let table = Arc::new(CredentialTable::default());
    let shared = Arc::clone(&table);
    let lookup: Arc<dyn andromeda_executor::ToolLookup> = tools;
    let w = world_custom(8, None, move |c| {
        c.egress = Some(andromeda_executor::service::EgressConfig {
            credentials: shared,
            listen: "127.0.0.1:7780".parse().unwrap(),
        });
        c.tools = Some(lookup);
        config(c);
    })
    .await;
    let mut action = execute(&w, program, args);
    if let Action::Execute { network, cwd, .. } = &mut action {
        *network = need;
        fake.cwd.lock().unwrap().clone_from(cwd);
    }
    shape(&mut action);
    let (origin, call) = if origin_operator {
        (ExecOrigin::Operator, None)
    } else {
        let ids = authorize(&w, &action, Utc::now());
        (
            ExecOrigin::Authorized {
                session: ids.0,
                call: ids.1,
            },
            Some(ids),
        )
    };
    let mut stream = w.service.start(origin, request(action, call)).await?;
    while !matches!(stream.events.recv().await, Some(ExecEvent::Started { .. })) {}
    let spawned = w.backend.spawned.lock().unwrap().last().cloned().unwrap();
    during(&spawned, &w);
    let grant = spawned.env.get("HTTPS_PROXY").map(|url| {
        let rest = url.strip_prefix("http://").unwrap();
        let (user, rest) = rest.split_once(':').unwrap();
        let (password, _) = rest.split_once('@').unwrap();
        table.authenticate(user, password).unwrap().grant
    });
    w.service
        .signal(
            spawned.spawn_id,
            if origin_operator {
                Principal::Operator
            } else {
                Principal::Harness
            },
            Signal::Term,
            SignalTarget::Group,
        )
        .await
        .unwrap();
    collect(&mut stream).await;
    Ok((spawned, grant, w))
}

const ENTRY: &str = "/home/harness/tools/hello/run";

fn fake_tools(broken: bool) -> Arc<FakeTools> {
    Arc::new(FakeTools {
        program: ENTRY.into(),
        broken,
        asked: std::sync::Mutex::new(Vec::new()),
        generations: std::sync::Mutex::new(Vec::new()),
        cwd: std::sync::Mutex::new(PathBuf::new()),
    })
}

/// A generation tool's own run (T06 §4.9.3, T02-15: the envelope grants
/// the program, not its hosts): exactly its `argv[1..]` plus the input as
/// the last argument gets the manifest's hosts with the envelope's, and the
/// sealed copy of its entry is what runs.
#[tokio::test]
async fn a_tools_own_run_gets_its_manifests_hosts_and_runs_its_sealed_file() {
    use andromeda_executor::egress::EgressGrant;
    let (spawned, grant) =
        tool_run(fake_tools(false), ENTRY, &["--quiet", "{\"q\":1}"], false).await;
    assert_eq!(spawned.program, "/home/harness.d/000002/tools/hello/run");
    assert_eq!(spawned.args, ["--quiet", "{\"q\":1}"]);
    assert_eq!(
        grant,
        Some(EgressGrant::Hosts(vec![
            "registry.npmjs.org".into(),
            "api.example.test".into(),
            ".cdn.example.test".into(),
        ]))
    );
}

/// Adversarial: the tool's program with other arguments (one more, one
/// fewer, a different flag) is not the tool's run: the envelope's hosts
/// only, and the shared tool home. It still runs the sealed copy (#402
/// review: any run of the entry, so a generation switch cannot swap the
/// program under any authorization). Otherwise any arguments to an
/// interpreter-like entry would carry the tool's hosts.
#[tokio::test]
async fn the_tools_program_with_other_arguments_gets_no_tool_hosts() {
    use andromeda_executor::egress::EgressGrant;
    for args in [
        &["--quiet"][..],
        &["--quiet", "{}", "extra"][..],
        &["--loud", "{}"][..],
    ] {
        let (spawned, grant) = tool_run(fake_tools(false), ENTRY, args, false).await;
        assert_eq!(
            spawned.program, "/home/harness.d/000002/tools/hello/run",
            "{args:?}"
        );
        assert_eq!(
            grant,
            Some(EgressGrant::Hosts(vec!["registry.npmjs.org".into()])),
            "{args:?}"
        );
        assert!(!spawned.env.contains_key("PYTHONNOUSERSITE"), "{args:?}");
    }
}

/// A tool's selftest, which the kernel runs (`ExecOrigin::KernelTool`,
/// T04-11): the same environment as the tool's own run, so a tool that
/// needs a writable HOME fails at its Tool change (coordinator 2026-12-13,
/// #402). A plain kernel run (a package install) keeps the shared tool
/// home, where npm and pip put what they install.
#[tokio::test]
async fn a_tools_selftest_runs_in_a_tool_runs_environment() {
    let w = world().await;
    let start = |origin: ExecOrigin| {
        let w = &w;
        async move {
            let mut stream = w
                .service
                .start(origin, request(execute(w, "echo", &["ok"]), None))
                .await
                .unwrap();
            collect(&mut stream).await;
            w.backend.spawned.lock().unwrap().last().cloned().unwrap()
        }
    };
    let selftest = start(ExecOrigin::KernelTool).await;
    let home = PathBuf::from(&selftest.env["HOME"]);
    assert!(home.starts_with(w.root.join("homes")), "{home:?}");
    assert!(!home.exists(), "removed when the run ended");
    assert_eq!(
        selftest.env.get("PYTHONNOUSERSITE").map(String::as_str),
        Some("1")
    );
    let install = start(ExecOrigin::Kernel).await;
    assert_eq!(
        install.env["HOME"],
        w.root.join("ws/.home").display().to_string()
    );
    assert!(!install.env.contains_key("PYTHONNOUSERSITE"));
}

/// A tool run whose HOME cannot be made is the kernel's failure, not the
/// caller's (500 `internal_error`, #402 review), and nothing is spawned.
#[tokio::test]
async fn a_tool_run_without_a_home_is_an_internal_error() {
    let refused = tool_run_shaped(
        fake_tools(false),
        ENTRY,
        &["--quiet", "{}"],
        false,
        NetworkNeed::Allowlist,
        |_| {},
        |c| c.tool_run_homes = c.tool_run_homes.join("missing/deeper"),
    )
    .await
    .map(|_| ())
    .unwrap_err();
    assert_eq!(
        (refused.status(), refused.body().error.as_str()),
        (500, "internal_error")
    );
}

/// The private homes a killed kernel left go when the service opens; other
/// entries, and another account's, stay (#402 review).
#[tokio::test]
async fn opening_the_service_sweeps_leftover_run_homes() {
    use std::os::unix::fs::MetadataExt as _;
    let planted = std::sync::Arc::new(std::sync::Mutex::new(PathBuf::new()));
    let seen = Arc::clone(&planted);
    let w = world_custom(8, None, move |c| {
        c.kernel_uid = std::fs::metadata(&c.tool_run_homes).unwrap().uid();
        let left = c.tool_run_homes.join("andromeda-tool-home-left");
        std::fs::create_dir(&left).unwrap();
        std::fs::create_dir(c.tool_run_homes.join("unrelated")).unwrap();
        *seen.lock().unwrap() = left;
    })
    .await;
    assert!(!planted.lock().unwrap().exists());
    assert!(w.root.join("homes/unrelated").exists());
}

/// A change to an action before it is authorized.
type ActionShape = Box<dyn FnOnce(&mut Action)>;

/// Adversarial (#402 review): the tool's exact program and arguments with
/// an environment of the caller's (`PYTHONPATH`, `NODE_OPTIONS`: the
/// caller's code would run inside the tool), or another working
/// directory, is not the tool's run: no manifest hosts, no private home.
#[tokio::test]
async fn the_tools_arguments_with_another_env_or_cwd_get_no_tool_hosts() {
    use andromeda_executor::egress::EgressGrant;
    let explicit = |name: &str, value: &str| EnvPolicy::Explicit {
        vars: std::collections::BTreeMap::from([(name.to_owned(), value.to_owned())]),
    };
    let shapes: Vec<(&str, ActionShape)> = vec![
        (
            "PYTHONPATH",
            Box::new(move |a: &mut Action| {
                if let Action::Execute { env, .. } = a {
                    *env = explicit("PYTHONPATH", "/workspace/x");
                }
            }),
        ),
        (
            "NODE_OPTIONS",
            Box::new(move |a: &mut Action| {
                if let Action::Execute { env, .. } = a {
                    *env = explicit("NODE_OPTIONS", "--require /workspace/x.js");
                }
            }),
        ),
        (
            "cwd",
            Box::new(|a: &mut Action| {
                if let Action::Execute { cwd, .. } = a {
                    cwd.push("elsewhere");
                }
            }),
        ),
    ];
    for (what, shape) in shapes {
        let (spawned, grant, _w) = tool_run_shaped(
            fake_tools(false),
            ENTRY,
            &["--quiet", "{}"],
            false,
            NetworkNeed::Allowlist,
            shape,
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(
            grant,
            Some(EgressGrant::Hosts(vec!["registry.npmjs.org".into()])),
            "{what}"
        );
        assert!(!spawned.env.contains_key("PYTHONNOUSERSITE"), "{what}");
    }
}

/// A tool's own run (coordinator 2026-12-13, #402): a private, empty HOME
/// the kernel created (read-only to the tool) and removes when the run
/// ends; no user site, none of the interpreter variables. And the lookup
/// names the generation the execution was authorized in. Adversarial,
/// with a real Python: a module planted in the shared tool home's user site
/// is not imported under the run's environment.
#[tokio::test]
async fn a_tools_own_run_gets_a_private_home_and_no_user_site() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let tools = fake_tools(false);
    // While the tool runs (#402 review): its HOME exists, is empty, the
    // kernel's, 0555, and Python run with the tool's environment does not
    // import a module planted in the shared tool home's user site.
    let checked = std::cell::Cell::new(false);
    let (spawned, _grant, w) = tool_run_while(
        Arc::clone(&tools),
        ENTRY,
        &["--quiet", "{}"],
        false,
        NetworkNeed::Allowlist,
        |_| {},
        |_| {},
        |spawned, w| {
            let home = PathBuf::from(&spawned.env["HOME"]);
            let meta = std::fs::metadata(&home).expect("the HOME exists while the tool runs");
            assert!(meta.is_dir());
            assert_eq!(meta.permissions().mode() & 0o7777, 0o555);
            assert_eq!(meta.uid(), std::fs::metadata(&w.root).unwrap().uid());
            assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0, "empty");
            planted_user_site_is_not_imported(&w.root.join("ws/.home"), &spawned.env);
            checked.set(true);
        },
    )
    .await
    .unwrap();
    assert!(checked.get());
    let home = PathBuf::from(&spawned.env["HOME"]);
    assert!(home.starts_with(w.root.join("homes")), "{home:?}");
    assert!(
        home.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("andromeda-tool-home-")
    );
    assert!(!home.exists(), "removed when the run ended");
    assert_eq!(
        spawned.env.get("PYTHONNOUSERSITE").map(String::as_str),
        Some("1")
    );
    for name in andromeda_executor::service::TOOL_RUN_UNSET {
        assert!(!spawned.env.contains_key(name), "{name}");
    }
    assert!(
        !spawned.env["PATH"].contains("/ws/.home"),
        "{}",
        spawned.env["PATH"]
    );
    assert_eq!(*tools.generations.lock().unwrap(), [w.ctx.generation()]);
}

/// Plant a module in `shared`'s user site: it imports with `HOME=shared`
/// (the control), and not with `env`. Needs `python3`, which every CI
/// runner has: its absence fails the test rather than skipping the check.
fn planted_user_site_is_not_imported(
    shared: &Path,
    env: &std::collections::BTreeMap<String, String>,
) {
    const PATH: &str = "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin";
    let probe = std::process::Command::new("python3")
        .args(["-c", "import site; print(site.getusersitepackages())"])
        .env_clear()
        .env("HOME", shared)
        .env("PATH", PATH)
        .output()
        .expect("python3 runs");
    assert!(probe.status.success(), "{probe:?}");
    let site = PathBuf::from(String::from_utf8_lossy(&probe.stdout).trim());
    assert!(site.starts_with(shared), "{}", site.display());
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("andromeda_planted.py"), "PLANTED = True\n").unwrap();
    let imports = |env: &std::collections::BTreeMap<String, String>| {
        std::process::Command::new("python3")
            .args(["-c", "import andromeda_planted"])
            .env_clear()
            .envs(env)
            .env("PATH", PATH)
            .current_dir("/")
            .status()
            .expect("python3 runs")
            .success()
    };
    let mut shared_env = std::collections::BTreeMap::new();
    shared_env.insert("HOME".to_owned(), shared.display().to_string());
    assert!(
        imports(&shared_env),
        "the control: the planted module imports with the shared home"
    );
    assert!(!imports(env), "a tool run does not import it");
}

/// A manifest that cannot be read refuses the run (fail closed, #402
/// review): neither the link path nor a credential, whatever its network.
#[tokio::test]
async fn a_tool_whose_manifest_cannot_be_read_is_refused() {
    for need in [NetworkNeed::Allowlist, NetworkNeed::None] {
        let refused = tool_run_with(fake_tools(true), ENTRY, &["--quiet", "{}"], false, need).await;
        assert!(
            matches!(
                refused,
                Err(ExecError::NotAuthorized {
                    why: "tool_unreadable"
                })
            ),
            "{need:?}: {:?}",
            refused.err()
        );
    }
}

/// #402 review: a tool's run without network runs its sealed file too, so
/// a generation switch cannot swap the program under any tool run; it gets
/// no credential (no network).
#[tokio::test]
async fn a_tools_run_without_network_runs_its_sealed_file() {
    let (spawned, grant) = tool_run_with(
        fake_tools(false),
        ENTRY,
        &["--quiet", "{}"],
        false,
        NetworkNeed::None,
    )
    .await
    .unwrap();
    assert_eq!(spawned.program, "/home/harness.d/000002/tools/hello/run");
    assert_eq!(grant, None);
}

/// Only an authorized run is looked up: an operator's `allowlist` stays
/// decided live, whatever program it names.
#[tokio::test]
async fn an_operators_run_is_never_taken_for_a_tools() {
    use andromeda_executor::egress::EgressGrant;
    let tools = fake_tools(false);
    let (spawned, grant) = tool_run(Arc::clone(&tools), ENTRY, &["--quiet", "{}"], true).await;
    assert_eq!(grant, Some(EgressGrant::Live));
    assert_eq!(spawned.program, ENTRY);
    assert!(tools.asked.lock().unwrap().is_empty());
}

/// Egress wiring part 2 (coordinator's condition, 2026-12-13): LISA's own
/// `harness-*` variables never reach an execution. Its environment is
/// built from the request alone, never inherited from the caller, and a
/// request naming any `*_PROXY` variable (LISA handing its credential on)
/// is refused; the only proxy variables an execution gets are its own
/// `exec-*` credential's.
#[tokio::test]
async fn lisas_proxy_variables_never_reach_an_execution() {
    for name in ["HTTPS_PROXY", "http_proxy", "ALL_PROXY"] {
        let w = world().await;
        let mut action = execute(&w, "echo", &["hi"]);
        if let Action::Execute { env, .. } = &mut action {
            *env = EnvPolicy::Explicit {
                vars: std::collections::BTreeMap::from([(
                    name.to_owned(),
                    "http://harness-x:secret@127.0.0.1:7780".to_owned(),
                )]),
            };
        }
        let refused = w
            .service
            .start(ExecOrigin::Operator, request(action, None))
            .await
            .err();
        assert!(
            matches!(&refused, Some(ExecError::BadRequest(why)) if why.contains(name)),
            "{name}: {refused:?}"
        );
        assert!(w.backend.spawned.lock().unwrap().is_empty(), "{name}");
    }
    // Without a credential of its own, no proxy variable at all.
    let w = world().await;
    let mut stream = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &[]), None),
        )
        .await
        .unwrap();
    collect(&mut stream).await;
    let spawned = w.backend.spawned.lock().unwrap().last().cloned().unwrap();
    assert!(
        !spawned
            .env
            .keys()
            .any(|k| !k.eq_ignore_ascii_case("NO_PROXY")
                && k.to_ascii_uppercase().ends_with("_PROXY")),
        "{:?}",
        spawned.env
    );
}

/// Q3 (the user's decision 2026-12-13, release item 36): without the packet
/// filter, `full` is refused (Landlock cannot keep LISA's owner port closed
/// while allowing the rest); with it, `full` runs; `allowlist` runs either
/// way (the helper limits its connects to 7780 without the filter).
#[tokio::test]
async fn full_network_needs_the_packet_filter() {
    let run = |no_filter: bool, need: NetworkNeed| async move {
        let backend = Arc::new(FakeBackend {
            no_filter,
            ..FakeBackend::default()
        });
        let w = world_custom(8, Some(backend), |_| {}).await;
        let mut action = execute(&w, "echo", &["ok"]);
        if let Action::Execute { network, .. } = &mut action {
            *network = need;
        }
        let started = w
            .service
            .start(ExecOrigin::Operator, request(action, None))
            .await;
        let result = match started {
            Ok(mut stream) => {
                collect(&mut stream).await;
                Ok(())
            }
            Err(e) => Err((e.status(), e.body().error, e.to_string())),
        };
        (result, w.audit.kinds())
    };
    let (refused, kinds) = run(true, NetworkNeed::Full).await;
    let (status, code, message) = refused.unwrap_err();
    assert_eq!((status, code.as_str()), (422, "posture_violation"));
    assert!(
        message.contains("NET_ADMIN") && message.contains("LISA"),
        "{message}"
    );
    assert!(!kinds.contains(&"exec.started"), "{kinds:?}");
    assert!(run(false, NetworkNeed::Full).await.0.is_ok());
    assert!(run(true, NetworkNeed::Allowlist).await.0.is_ok());
}

/// Release item 57 (T06 §4.12.2 step 7): a run whose `HOME` is the tool account's own
/// starts only when that home is a directory, not a link: a missing one or
/// a link is refused with 503 `tool_home_unavailable` and its reason before
/// anything is spawned, instead of failing at the launcher's `chdir` as an
/// opaque `spawn_failed`. Once it is there, the same run starts.
#[tokio::test]
async fn a_run_needs_the_tool_accounts_home() {
    let w = world().await;
    let home = w.root.join("ws/.home");
    let start = || async {
        w.service
            .start(
                ExecOrigin::Operator,
                request(execute(&w, "echo", &["x"]), None),
            )
            .await
            .map(|_| ())
    };
    std::fs::remove_dir(&home).unwrap();
    let refused = start().await.unwrap_err();
    assert!(
        matches!(
            refused,
            ExecError::ToolHomeUnavailable { reason: "missing" }
        ),
        "{refused:?}"
    );
    assert_eq!(refused.status(), 503);
    let body = refused.body();
    assert_eq!(body.error, "tool_home_unavailable");
    assert_eq!(
        body.details.get("reason"),
        Some(&serde_json::json!("missing"))
    );
    // A link in its place (to a real directory) is not a home either.
    let elsewhere = w.root.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &home).unwrap();
    let refused = start().await.unwrap_err();
    assert!(
        matches!(
            refused,
            ExecError::ToolHomeUnavailable {
                reason: "not_a_directory"
            }
        ),
        "{refused:?}"
    );
    assert!(w.backend.spawned.lock().unwrap().is_empty());
    std::fs::remove_file(&home).unwrap();
    std::fs::create_dir(&home).unwrap();
    std::fs::set_permissions(&home, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    start().await.unwrap();
}

/// The checks `tool_home_check` makes, for runs and the health body (T06
/// §4.12.2 step 7): with the tool account's uid given, a home owned by
/// anyone else is `wrong_owner`; one its group or others may write to is
/// `insecure_mode`, whoever owns it.
#[tokio::test]
async fn the_tool_home_must_be_the_tool_accounts() {
    let w = world().await;
    let home = w.root.join("ws/.home");
    let me = rustix::process::geteuid().as_raw();
    assert_eq!(andromeda_executor::tool_home_check(&home, Some(me)), Ok(()));
    assert_eq!(andromeda_executor::tool_home_check(&home, None), Ok(()));
    assert_eq!(
        andromeda_executor::tool_home_check(&home, Some(me + 1)),
        Err("wrong_owner")
    );
    assert_eq!(
        andromeda_executor::tool_home_check(&w.root.join("gone"), None),
        Err("missing")
    );
    let file = w.root.join("file");
    std::fs::write(&file, b"x").unwrap();
    assert_eq!(
        andromeda_executor::tool_home_check(&file, None),
        Err("not_a_directory")
    );
    for open in [0o770, 0o757, 0o777] {
        set_mode(&home, open);
        for uid in [Some(me), None] {
            assert_eq!(
                andromeda_executor::tool_home_check(&home, uid),
                Err(andromeda_executor::TOOL_HOME_INSECURE_MODE),
                "{open:o}"
            );
        }
    }
    set_mode(&home, 0o750);
    assert_eq!(andromeda_executor::tool_home_check(&home, Some(me)), Ok(()));
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Release item 57's mode half, at the run: a tool home its group or
/// others may write to is refused as `insecure_mode` before anything is
/// spawned (another principal could plant rc files the run reads), with the
/// move-aside remedy and never a chmod or chown; closed again, the run
/// starts.
#[tokio::test]
async fn a_run_refuses_a_tool_home_open_to_others() {
    let w = world().await;
    let home = w.root.join("ws/.home");
    set_mode(&home, 0o775);
    let refused = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &["x"]), None),
        )
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(
            refused,
            ExecError::ToolHomeUnavailable { reason } if reason == andromeda_executor::TOOL_HOME_INSECURE_MODE
        ),
        "{refused:?}"
    );
    let message = refused.to_string();
    assert!(message.contains("move it aside"), "{message}");
    assert!(message.contains("Do not chmod it"), "{message}");
    assert!(w.backend.spawned.lock().unwrap().is_empty());
    set_mode(&home, 0o700);
    w.service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &["x"]), None),
        )
        .await
        .map(|_| ())
        .unwrap();
}

/// Each `tool_home_unavailable` reason says what to do (coordinator,
/// release item 57, in `andromeda doctor`'s words, #494): "restart" is the
/// container's (or the VM's andromeda-prepare.service), never andromedad's
/// alone; a missing home has the no-init fallback as the tool account;
/// another owner's or an open one is moved aside, and the message says not
/// to chown or chmod it (the other reasons mention neither).
#[test]
fn every_tool_home_reason_says_what_to_do() {
    const RESTART: &str =
        "restart the container (in a VM, `systemctl restart andromeda-prepare.service`, or reboot)";
    const ALONE: &str = "restarting andromedad alone does not";
    for (reason, says, never) in [
        (
            "missing",
            vec![
                RESTART,
                ALONE,
                "andromeda-init makes it, owned by agent, mode 0700",
                "`sudo -u agent mkdir -m 0700 <workspace>/.home`",
            ],
            None,
        ),
        (
            "not_a_directory",
            vec!["remove or rename what is at that path", RESTART, ALONE],
            None,
        ),
        (
            "wrong_owner",
            vec!["move it aside or remove it", RESTART, ALONE],
            Some("Do not chown it"),
        ),
        (
            andromeda_executor::TOOL_HOME_INSECURE_MODE,
            vec!["move it aside or remove it", RESTART, ALONE],
            Some("Do not chmod it"),
        ),
        (
            "unreadable",
            vec![
                "check the permissions and mounts of the workspace volume (a restart alone does not fix it)",
            ],
            None,
        ),
    ] {
        let message = ExecError::ToolHomeUnavailable { reason }.to_string();
        assert!(message.starts_with("the tool account's home "), "{message}");
        for part in says {
            assert!(message.contains(part), "{reason}: {part:?} in {message}");
        }
        // chown or chmod only in the warning: never as the remedy.
        let rest = match never {
            Some(warning) => {
                assert!(message.contains(warning), "{reason}: {message}");
                message.replace(warning, "")
            }
            None => message.clone(),
        };
        assert!(
            !rest.contains("chown") && !rest.contains("chmod"),
            "{reason}: {message}"
        );
    }
}

/// Release item 57's owner half, at the run: with the tool account's uid
/// set, a home owned by anyone else is refused as `wrong_owner` (another
/// owner could have planted files tool runs read); set to its owner, the
/// run starts.
#[tokio::test]
async fn a_run_refuses_a_tool_home_of_another_owner() {
    let w = world().await;
    let me = rustix::process::geteuid().as_raw();
    w.service.set_tool_uid_for_tests(Some(me + 1));
    let refused = w
        .service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &["x"]), None),
        )
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(
            refused,
            ExecError::ToolHomeUnavailable {
                reason: "wrong_owner"
            }
        ),
        "{refused:?}"
    );
    // What to do, and never chown (release item 57).
    let message = refused.to_string();
    assert!(message.contains("move it aside"), "{message}");
    assert!(message.contains("Do not chown it"), "{message}");
    assert!(w.backend.spawned.lock().unwrap().is_empty());
    w.service.set_tool_uid_for_tests(Some(me));
    w.service
        .start(
            ExecOrigin::Operator,
            request(execute(&w, "echo", &["x"]), None),
        )
        .await
        .map(|_| ())
        .unwrap();
}
