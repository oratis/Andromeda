//! The executor service inside `andromedad` (T06-10, Track B): opened over
//! step 7's helper link after step 7, it serves `/v2/exec` and the
//! kernel's own runs.

mod support;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use andromeda_core::{NetworkNeed, PostureKind};
use andromeda_daemon::executor::{LinkBackend, exec_rules};
use andromeda_daemon::posture::{HelperLink, Intervals, maintain};
use andromeda_executor::backend::{BackendError, SandboxBackend};
use andromeda_executor::proto::{
    ClientMessage, Direction, Frame, FrameDecoder, HelloOk, HelperCapabilities, HelperMessage,
    Signal,
};
use andromeda_executor::spawner::{ControlEvent, ProcessConnection, ProcessControl, ProcessEvent};
use andromeda_runtime::sessions::KernelContext as _;
use chrono::Utc;
use serde_json::{Value, json};
use support::{Fixture, call};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// A helper's capabilities: the executor's golden handshake.
fn handshake() -> HelperCapabilities {
    let mut wire: Value = serde_json::from_str(include_str!(
        "../../andromeda-executor/tests/golden/hello_ok.json"
    ))
    .unwrap();
    // The message's `type` tag is the frame's, not the body's.
    wire.as_object_mut().unwrap().remove("type");
    let hello: HelloOk = serde_json::from_value(wire).unwrap();
    *hello.capabilities.unwrap()
}

/// Less than [`handshake`]: no Landlock, no seccomp.
fn weaker() -> HelperCapabilities {
    let mut caps = handshake();
    caps.landlock.abi = None;
    caps.landlock.fs = false;
    caps.landlock.net = false;
    caps.landlock.scopes = false;
    caps.seccomp.available = false;
    caps
}

/// What the fake helper is told to do.
enum Cmd {
    /// Take the next connection with this handshake.
    Serve(HelperCapabilities),
    /// Push `capabilities_changed`.
    Push(HelperCapabilities),
    /// Close the connection.
    Close,
}

/// A privileged helper that speaks just enough of the protocol: the
/// handshake, `pong`, `capabilities_changed`, and closing. The receiver
/// hears of each connection that ended, from either side.
fn fake_helper(
    socket: &Path,
) -> (
    tokio::sync::mpsc::UnboundedSender<Cmd>,
    tokio::sync::mpsc::UnboundedReceiver<()>,
) {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Cmd>();
    let (ended_tx, ended) = tokio::sync::mpsc::unbounded_channel::<()>();
    tokio::spawn(async move {
        let send = |message: &HelperMessage| {
            message
                .to_frame()
                .unwrap()
                .encode(Direction::ToClient)
                .unwrap()
        };
        while let Some(cmd) = rx.recv().await {
            let Cmd::Serve(caps) = cmd else { continue };
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut decoder = FrameDecoder::new(Direction::ToHelper);
            let mut buf = vec![0_u8; 65536];
            let mut greeted = false;
            // A write the client no longer reads (it dropped the
            // connection) ends the connection, as a closed read does.
            'connection: loop {
                tokio::select! {
                    n = stream.read(&mut buf) => {
                        let Ok(n) = n else { break };
                        if n == 0 { break; }
                        decoder.push(&buf[..n]);
                        while let Ok(Some(Frame::Control(text))) = decoder.next_frame() {
                            let reply = match ClientMessage::decode(&text) {
                                Ok(ClientMessage::Hello(_)) if !greeted => {
                                    greeted = true;
                                    let mut hello = hello_ok();
                                    hello.capabilities = Some(Box::new(caps.clone()));
                                    Some(send(&HelperMessage::HelloOk(hello)))
                                }
                                Ok(ClientMessage::Ping {}) => Some(send(&HelperMessage::Pong {})),
                                _ => None,
                            };
                            if let Some(reply) = reply
                                && stream.write_all(&reply).await.is_err()
                            {
                                break 'connection;
                            }
                        }
                    }
                    cmd = rx.recv() => match cmd {
                        Some(Cmd::Push(caps)) => {
                            let update = HelperMessage::CapabilitiesChanged(
                                andromeda_executor::proto::CapabilitiesUpdate { capabilities: Box::new(caps) },
                            );
                            if stream.write_all(&send(&update)).await.is_err() {
                                break 'connection;
                            }
                        }
                        Some(Cmd::Close) | None => break,
                        Some(Cmd::Serve(_)) => {}
                    },
                }
            }
            let _ = ended_tx.send(());
        }
    });
    (tx, ended)
}

fn hello_ok() -> HelloOk {
    let mut wire: Value = serde_json::from_str(include_str!(
        "../../andromeda-executor/tests/golden/hello_ok.json"
    ))
    .unwrap();
    wire.as_object_mut().unwrap().remove("type");
    serde_json::from_value(wire).unwrap()
}

fn operator_body() -> String {
    json!({"action": {"kind": "execute", "program": "echo", "args": ["hello"], "cwd": "/workspace",
                      "env": {"mode": "minimal"}, "network": "none", "write_roots": [],
                      "limits": {"wall_seconds": 60, "cpu_seconds": null, "memory_bytes": null,
                                 "max_processes": null, "output_bytes": 1_048_576}},
           "stdin": "none", "tty": false})
    .to_string()
}

/// After step 7 the kernel holds the executor service, whether or not a
/// helper is connected: `/v2/exec` is answered by the service itself (no
/// helper here: no sandbox for the profile), not by the route's "not
/// running", and its in-flight table is in place.
#[tokio::test]
async fn the_service_is_open_after_step_seven() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let kernel = f.boot().await.unwrap();
    assert!(kernel.exec.is_some() && kernel.executor.is_some());
    let (status, body) = call(
        &kernel.control_router(),
        f.me + 3,
        "POST",
        "/v2/exec",
        &operator_body(),
    )
    .await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"], "sandbox_unavailable");
    assert_ne!(body["message"], "the executor is not running", "{body}");
    assert!(f.kernel().join("exec/inflight.json").exists());
    kernel.stop("test").await;
}

/// An executor service that cannot open does not refuse the start, and is
/// its own reason in the health body (#349 review): `executor.open` is
/// false and `/v2/exec` answers the route's "not running".
#[tokio::test]
async fn an_executor_that_cannot_open_is_named_in_health() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let kernel = f.boot().await.unwrap();
    // The spill directory cannot be made: its parent is a file.
    let cache = kernel.paths.cache_dir();
    kernel.stop("test").await;
    std::fs::remove_dir_all(&cache).unwrap();
    std::fs::write(&cache, b"not a directory").unwrap();
    let kernel = f.boot().await.unwrap();
    assert!(kernel.executor.is_none() && kernel.exec.is_none());
    let router = kernel.control_router();
    let (status, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(status, 200);
    assert_eq!(health["executor"]["open"], false, "{health}");
    assert_eq!(health["status"], "degraded");
    let (status, body) = call(&router, f.me + 3, "POST", "/v2/exec", &operator_body()).await;
    assert_eq!(
        (status, &body["error"]),
        (503, &json!("sandbox_unavailable")),
        "{body}"
    );
    kernel.stop("test").await;
}

/// Executions a previous instance left in its in-flight table are settled
/// at the open (`exec.finished`, `orphaned`), through the kernel's audit
/// log: the service's audit sink is wired.
#[tokio::test]
async fn executions_a_previous_instance_left_are_recorded() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    f.boot().await.unwrap().stop("test").await;
    let exec = uuid::Uuid::new_v4().to_string();
    std::fs::write(
        f.kernel().join("exec/inflight.json"),
        json!({"schema": 1, "execs": [{"exec": exec, "principal": "operator", "session": null,
                                       "call": null, "started_at": "2026-12-12T00:00:00Z", "pid": 4242}]})
        .to_string(),
    )
    .unwrap();
    f.boot().await.unwrap().stop("test").await;
    let orphaned: Vec<Value> = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"] == "exec.finished" && r["data"]["reason"] == "orphaned")
        .collect();
    assert_eq!(orphaned.len(), 1);
    assert_eq!(orphaned[0]["data"]["exec"], exec);
}

/// The rules the service enforces are the generation's `[exec]` and the
/// built-in `[ceiling]`, the network bound by posture kind.
#[tokio::test]
async fn the_rules_are_the_generations_exec_and_the_ceiling() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let kernel = f.boot().await.unwrap();
    let snapshot = kernel.context.snapshot();
    let personal = exec_rules(&snapshot.rules, PostureKind::Personal);
    assert_eq!(personal.default_profile.as_str(), "workspace");
    assert_eq!(
        (
            personal.max.wall_seconds,
            personal.max.memory_bytes,
            personal.max.max_processes,
            personal.max.output_bytes
        ),
        (3600, 4_294_967_296, 1024, 8_388_608)
    );
    assert_eq!(personal.max_network, NetworkNeed::Allowlist);
    assert_eq!(
        exec_rules(&snapshot.rules, PostureKind::Disposable).max_network,
        NetworkNeed::Full
    );
    kernel.stop("test").await;
}

/// The backend over the link: nothing without a helper; with one, its
/// capabilities are the connection's handshake. A helper that then pushes
/// less, or a reconnect to a weaker one, is no sandbox until it reports
/// the floor again (#313, #349 review: never a spawn with less than any
/// handshake on the link reported). Adversarial: following the latest
/// report, or the latest handshake, would let a helper that claims less
/// lower the sandbox every execution gets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_backend_keeps_the_handshake_as_its_floor() {
    let none = LinkBackend::new(HelperLink::new(None));
    assert_eq!(
        (none.name(), none.capabilities()),
        ("none".to_owned(), None)
    );
    assert!(matches!(none.list().await, Err(BackendError::Unavailable)));

    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    let socket = dir.path().join("helper.sock");
    let (helper, _ended) = fake_helper(&socket);
    let link = HelperLink::new(None);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(maintain(
        Arc::clone(&booted.posture),
        socket.clone(),
        link.clone(),
        Intervals {
            mounts: Duration::from_millis(100),
            periodic: Duration::from_secs(3600),
        },
        async {
            let _ = stopped.await;
        },
    ));
    let mut clients = link.subscribe();
    helper.send(Cmd::Serve(handshake())).unwrap();
    clients.wait_for(Option::is_some).await.unwrap();
    let backend = LinkBackend::new(link.clone());
    assert_eq!(backend.capabilities(), Some(handshake()));
    assert_eq!(backend.name(), handshake().backend);

    let mut reports = link.subscribe_reported();
    reports.borrow_and_update();
    helper.send(Cmd::Push(weaker())).unwrap();
    reports
        .wait_for(|r| r.as_deref() == Some(&weaker()))
        .await
        .unwrap();
    assert_eq!(
        backend.capabilities(),
        None,
        "less than the floor: no sandbox"
    );
    assert_eq!(
        link.floor(),
        andromeda_daemon::start::requirements(&handshake())
    );
    helper.send(Cmd::Push(handshake())).unwrap();
    reports
        .wait_for(|r| r.as_deref() == Some(&handshake()))
        .await
        .unwrap();
    assert_eq!(backend.capabilities(), Some(handshake()));

    // A reconnect to a weaker helper: its own handshake is no floor.
    helper.send(Cmd::Close).unwrap();
    clients.wait_for(Option::is_none).await.unwrap();
    helper.send(Cmd::Serve(weaker())).unwrap();
    clients.wait_for(Option::is_some).await.unwrap();
    assert_eq!(link.handshake().as_deref(), Some(&weaker()));
    assert_eq!(
        backend.capabilities(),
        None,
        "a weaker helper is no sandbox"
    );
    // A spawn built while the stronger helper was there (or asking for
    // nothing) is refused before it reaches the weaker one.
    let Ok(ClientMessage::Spawn(mut request)) = ClientMessage::decode(include_str!(
        "../../andromeda-executor/tests/golden/spawn.json"
    )) else {
        panic!("the golden spawn is a spawn");
    };
    request.require = andromeda_executor::proto::Requirements {
        landlock: false,
        seccomp: false,
        cgroup: false,
    };
    let spawned = tokio::time::timeout(Duration::from_secs(5), backend.spawn(*request))
        .await
        .expect("refused at once, not sent");
    assert!(matches!(spawned, Err(BackendError::Unavailable)));
    // The executor over this link refuses rather than runs with less.
    let exec = booted.executor.as_ref().unwrap();
    exec.replace_backend(Arc::new(LinkBackend::new(link.clone())));
    let refused = exec
        .start(
            andromeda_executor::ExecOrigin::Operator,
            serde_json::from_str(&operator_body()).unwrap(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(refused.body().error, "sandbox_unavailable");

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    booted.stop("test").await;
}

/// Plays a helper whose every spawn starts and runs until it is killed,
/// one by one or by `kill_all`.
#[derive(Default)]
struct Holding {
    live: Arc<std::sync::Mutex<Vec<tokio::sync::mpsc::Sender<ProcessControl>>>>,
}

fn applied(
    request: &andromeda_executor::proto::SpawnRequest,
) -> andromeda_executor::proto::Applied {
    use andromeda_executor::proto::{
        Applied, AppliedLandlock, AppliedRlimits, AppliedSeccomp, InetRule, LandlockStatus,
    };
    Applied {
        spawn_id: request.spawn_id,
        launch_digest: request.launch_digest().unwrap(),
        program_resolved: format!("/usr/bin/{}", request.program),
        uid: 1_000_000,
        gid: 1_000_000,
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

impl SandboxBackend for Holding {
    fn name(&self) -> String {
        handshake().backend
    }
    fn capabilities(&self) -> Option<HelperCapabilities> {
        Some(handshake())
    }
    fn spawn(
        &self,
        request: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_executor::backend::BoxFut<'_, Result<ProcessConnection, BackendError>> {
        use andromeda_executor::proto::{Exit, ExitUsage, Started};
        let live = Arc::clone(&self.live);
        Box::pin(async move {
            let (events_tx, events) = tokio::sync::mpsc::channel(8);
            let (control, mut control_rx) = tokio::sync::mpsc::channel(8);
            // `kill_all` reaches the process as a KILL of its group.
            let (kill_tx, mut kill_rx) = tokio::sync::mpsc::channel(1);
            live.lock().unwrap().push(kill_tx);
            tokio::spawn(async move {
                let applied = applied(&request);
                let _ = events_tx
                    .send(ProcessEvent::Started(Started {
                        spawn_id: request.spawn_id,
                        program_resolved: applied.program_resolved.clone(),
                        launch_digest: applied.launch_digest.clone(),
                        applied: Box::new(applied),
                    }))
                    .await;
                loop {
                    let message = tokio::select! {
                        m = control_rx.recv() => m,
                        m = kill_rx.recv() => m,
                    };
                    let Some(message) = message else { return };
                    if let ProcessControl::Signal(Signal::Kill, _) = message {
                        let _ = events_tx
                            .send(ProcessEvent::Exit(Exit {
                                spawn_id: request.spawn_id,
                                exit_code: None,
                                signal: Some("KILL".into()),
                                usage: ExitUsage {
                                    cpu_user_ms: None,
                                    cpu_sys_ms: None,
                                    memory_peak_bytes: None,
                                },
                                oom_kill: false,
                                leftovers_killed: 0,
                                backstop: false,
                            }))
                            .await;
                        return;
                    }
                }
            });
            Ok(ProcessConnection { events, control })
        })
    }
    fn apt(
        &self,
        _: andromeda_executor::proto::AptRequest,
    ) -> andromeda_executor::backend::BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn attach(
        &self,
        _: andromeda_executor::proto::SpawnId,
    ) -> andromeda_executor::backend::BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn list(
        &self,
    ) -> andromeda_executor::backend::BoxFut<
        '_,
        Result<Vec<andromeda_executor::proto::LiveSpawn>, BackendError>,
    > {
        Box::pin(async { Ok(vec![]) })
    }
    fn kill_all(
        &self,
        accounts: Vec<andromeda_executor::proto::Account>,
        blocked: bool,
    ) -> andromeda_executor::backend::BoxFut<
        '_,
        Result<andromeda_executor::proto::KillAllOk, BackendError>,
    > {
        let live: Vec<_> = self.live.lock().unwrap().drain(..).collect();
        Box::pin(async move {
            let killed_spawns = u32::try_from(live.len()).unwrap();
            for kill in live {
                let _ = kill
                    .send(ProcessControl::Signal(
                        Signal::Kill,
                        andromeda_executor::proto::SignalTarget::Group,
                    ))
                    .await;
            }
            Ok(andromeda_executor::proto::KillAllOk {
                accounts,
                killed_spawns,
                swept_pids: Some(0),
                remaining: Some(0),
                blocked,
            })
        })
    }
    fn unblock(
        &self,
        _: Vec<andromeda_executor::proto::Account>,
    ) -> andromeda_executor::backend::BoxFut<'_, Result<(), BackendError>> {
        Box::pin(async { Ok(()) })
    }
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<ControlEvent> {
        tokio::sync::broadcast::channel(1).1
    }
}

/// #349 review, T06 §4.14: a personal mount that appears (the mount table
/// read again at the mount interval, as `maintain` does) ends a running
/// execution whose sandbox was decided without it, `posture_changed`,
/// through the watcher boot starts. Adversarial: without it, `sleep 3000;
/// cat /mnt/new/*` reads the new mount for its whole wall clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_personal_mount_ends_running_executions() {
    use andromeda_daemon::posture::{Inputs, PostureState};
    use andromeda_env::Trigger;
    use andromeda_executor::ExecOrigin;
    use andromeda_executor::api::{ExecEvent, ExecRequest, ExitReason};
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    let exec = Arc::clone(booted.executor.as_ref().unwrap());
    // The fixture's tool home is the test user's: only root could hand it
    // to the fake tool account (release item 57's owner check).
    exec.set_tool_uid_for_tests(Some(f.me));
    exec.replace_backend(Arc::new(Holding::default()));
    let root = tempfile::tempdir_in("/var/tmp").unwrap();
    let table = root.path().join("proc/self/mountinfo");
    std::fs::create_dir_all(table.parent().unwrap()).unwrap();
    std::fs::write(&table, "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n").unwrap();
    let state = Arc::new(PostureState::new(
        Inputs {
            deploy: andromeda_env::overrides::DeployPosture::default(),
            harness_toml: root.path().join("none/harness.toml"),
            identity: andromeda_env::report::IdentityFinding {
                kernel_uid: Some(f.me),
                harness_uid: Some(f.me + 1),
                tool_uid: Some(f.me + 2),
            },
            ours: Vec::new(),
            workspace: Vec::new(),
            host_channel_vsock: false,
            egress_proxy_running: false,
            profile: Err("not needed".into()),
            fs: Arc::new(andromeda_env::hostfs::FixtureFs::new(root.path())),
            sys: Arc::new(andromeda_env::hostfs::RealSys),
        },
        Arc::clone(&booted.context),
        booted.audit.clone(),
    ));
    state
        .evaluate(Trigger::Startup, Some(Some(handshake())), Utc::now())
        .await
        .unwrap();
    let watcher =
        andromeda_daemon::executor::kill_on_new_mounts(state.changes(), Arc::clone(&exec));

    let request: ExecRequest = serde_json::from_value(json!({
        "action": {"kind": "execute", "program": "sleep", "args": ["3000"],
                   "cwd": booted.paths.workspace(), "env": {"mode": "minimal"},
                   "network": "none", "write_roots": [],
                   "limits": {"wall_seconds": 3600, "cpu_seconds": null, "memory_bytes": null,
                              "max_processes": null, "output_bytes": 1_048_576}},
        "stdin": "none", "tty": false}))
    .unwrap();
    let mut stream = exec.start(ExecOrigin::Operator, request).await.unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(maintain(
        Arc::clone(&state),
        root.path().join("no-helper.sock"),
        HelperLink::new(None),
        Intervals {
            mounts: Duration::from_millis(100),
            periodic: Duration::from_secs(3600),
        },
        async {
            let _ = stopped.await;
        },
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    std::fs::write(
        &table,
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:5 /alice /home/alice rw - ext4 /dev/sdb1 rw\n",
    )
    .unwrap();
    let exit = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(event) = stream.events.recv().await {
            if let ExecEvent::Exit(exit) = event {
                return Some(exit);
            }
        }
        None
    })
    .await
    .expect("the execution ends within 10 s")
    .expect("an exit event");
    assert_eq!(exit.reason, ExitReason::PostureChanged);
    watcher.abort();
    stop.send(()).unwrap();
    task.await.unwrap();
    booted.stop("test").await;
}

/// Records step 13's spawns; each runs until signalled.
#[derive(Default)]
struct Recorder(std::sync::Mutex<Vec<andromeda_executor::proto::SpawnRequest>>);

impl andromeda_daemon::supervisor::Launch for Recorder {
    fn spawn(
        &self,
        request: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::supervisor::ServiceProcess, String>,
    > {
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

/// No LISA is installed here: the preflight passes anyway.
struct Installed;

impl andromeda_daemon::start::LisaPreflight for Installed {
    fn check(
        &self,
        _paths: &andromeda_core::Paths,
    ) -> andromeda_daemon::supervisor::BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// #349 review, T06 §4.12.8: the emergency stop's `kill_all{tool}` goes
/// through the executor service, so a running execution ends `stopped`.
/// Adversarial: through the raw helper client the process dies all the
/// same, but its record says `signaled`, as if something else had killed
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_emergency_stop_records_executions_stopped() {
    use andromeda_executor::ExecOrigin;
    use andromeda_executor::api::{ExecEvent, ExitReason};
    // Not under /tmp: the factory profiles grant /tmp for writing, which
    // must not hold the state directory, or `workspace` is unavailable.
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let mut kernel = f.boot().await.unwrap();
    let exec = Arc::clone(kernel.executor.as_ref().unwrap());
    // The fixture's tool home is the test user's: only root could hand it
    // to the fake tool account (release item 57's owner check).
    exec.set_tool_uid_for_tests(Some(f.me));
    let holding = Arc::new(Holding::default());
    exec.replace_backend(Arc::clone(&holding) as _);
    kernel.lisa_preflight = Arc::new(Installed);
    kernel.start_services_with(Some(Arc::new(Recorder::default()) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    let request = serde_json::from_value(json!({
        "action": {"kind": "execute", "program": "sleep", "args": ["3000"],
                   "cwd": kernel.paths.workspace(), "env": {"mode": "minimal"},
                   "network": "none", "write_roots": [],
                   "limits": {"wall_seconds": 3600, "cpu_seconds": null, "memory_bytes": null,
                              "max_processes": null, "output_bytes": 1_048_576}},
        "stdin": "none", "tty": false}))
    .unwrap();
    let mut stream = exec.start(ExecOrigin::Operator, request).await.unwrap();
    for _ in 0..200 {
        if !holding.live.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    kernel.emergency.set_hook_timeout(Duration::from_secs(5));
    let _ = kernel
        .emergency
        .stop(
            andromeda_core::Principal::Operator,
            Some("test".into()),
            Utc::now(),
        )
        .await;
    let exit = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(event) = stream.events.recv().await {
            if let ExecEvent::Exit(exit) = event {
                return Some(exit);
            }
        }
        None
    })
    .await
    .expect("the execution ends within 10 s")
    .expect("an exit event");
    assert_eq!(exit.reason, ExitReason::Stopped);
    supervisor.stop_all().await;
    kernel.stop("test").await;
}

/// #349 review: a helper that reports a mechanism its handshake lacked (a
/// push after a selftest) still runs executions: only the latest report is
/// checked against what a spawn requires, as for services. Adversarial:
/// checking the handshake too refuses every execution until a reconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_helper_that_gains_a_mechanism_still_runs_executions() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    let socket = dir.path().join("helper.sock");
    let (helper, _ended) = fake_helper(&socket);
    let link = HelperLink::new(None);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(maintain(
        Arc::clone(&booted.posture),
        socket.clone(),
        link.clone(),
        Intervals {
            mounts: Duration::from_millis(100),
            periodic: Duration::from_secs(3600),
        },
        async {
            let _ = stopped.await;
        },
    ));
    let mut clients = link.subscribe();
    helper.send(Cmd::Serve(weaker())).unwrap();
    clients.wait_for(Option::is_some).await.unwrap();
    let backend = LinkBackend::new(link.clone());
    assert_eq!(backend.capabilities(), Some(weaker()));
    let mut reports = link.subscribe_reported();
    reports.borrow_and_update();
    helper.send(Cmd::Push(handshake())).unwrap();
    reports
        .wait_for(|r| r.as_deref() == Some(&handshake()))
        .await
        .unwrap();
    assert_eq!(
        backend.capabilities(),
        Some(weaker()),
        "more than the handshake is still a sandbox"
    );
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    booted.stop("test").await;
}

/// #349 review: boot starts the watcher that ends executions on a new
/// personal mount, over the booted posture's changes (a dead receiver would
/// end it at once), and only with an executor.
#[tokio::test]
async fn boot_starts_the_mount_watcher_with_the_executor() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    let watch = booted
        .mount_watch
        .as_ref()
        .expect("started with the executor");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!watch.is_finished(), "it watches the booted posture");
    let cache = booted.paths.cache_dir();
    booted.stop("test").await;

    // Without an executor there is nothing to watch for.
    std::fs::remove_dir_all(&cache).unwrap();
    std::fs::write(&cache, b"not a directory").unwrap();
    let booted = f.boot().await.unwrap();
    assert!(booted.executor.is_none() && booted.mount_watch.is_none());
    booted.stop("test").await;
}

/// Plays a helper whose every spawn starts, writes `stderr` and ends as
/// scripted; records each spawn.
struct Scripted {
    exit_code: Option<i32>,
    signal: Option<&'static str>,
    stderr: &'static [u8],
    seen: Arc<std::sync::Mutex<Vec<andromeda_executor::proto::SpawnRequest>>>,
    /// When set, a spawn ends only once this is notified (a run held open).
    hold: Option<Arc<tokio::sync::Notify>>,
}

impl SandboxBackend for Scripted {
    fn name(&self) -> String {
        handshake().backend
    }
    fn capabilities(&self) -> Option<HelperCapabilities> {
        Some(handshake())
    }
    fn spawn(
        &self,
        request: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_executor::backend::BoxFut<'_, Result<ProcessConnection, BackendError>> {
        use andromeda_executor::proto::{Exit, ExitUsage, Started};
        self.seen.lock().unwrap().push(request.clone());
        let (exit_code, signal, stderr) = (self.exit_code, self.signal, self.stderr);
        let hold = self.hold.clone();
        Box::pin(async move {
            let (events_tx, events) = tokio::sync::mpsc::channel(8);
            let (control, control_rx) = tokio::sync::mpsc::channel(8);
            tokio::spawn(async move {
                let applied = applied(&request);
                let _ = events_tx
                    .send(ProcessEvent::Started(Started {
                        spawn_id: request.spawn_id,
                        program_resolved: applied.program_resolved.clone(),
                        launch_digest: applied.launch_digest.clone(),
                        applied: Box::new(applied),
                    }))
                    .await;
                if !stderr.is_empty() {
                    let _ = events_tx.send(ProcessEvent::Stderr(stderr.to_vec())).await;
                }
                if let Some(hold) = hold {
                    hold.notified().await;
                }
                let _ = events_tx
                    .send(ProcessEvent::Exit(Exit {
                        spawn_id: request.spawn_id,
                        exit_code,
                        signal: signal.map(str::to_owned),
                        usage: ExitUsage {
                            cpu_user_ms: None,
                            cpu_sys_ms: None,
                            memory_peak_bytes: None,
                        },
                        oom_kill: false,
                        leftovers_killed: 0,
                        backstop: false,
                    }))
                    .await;
                // Keep the control end alive until the run has ended.
                drop(control_rx);
            });
            Ok(ProcessConnection { events, control })
        })
    }
    fn apt(
        &self,
        _: andromeda_executor::proto::AptRequest,
    ) -> andromeda_executor::backend::BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn attach(
        &self,
        _: andromeda_executor::proto::SpawnId,
    ) -> andromeda_executor::backend::BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn list(
        &self,
    ) -> andromeda_executor::backend::BoxFut<
        '_,
        Result<Vec<andromeda_executor::proto::LiveSpawn>, BackendError>,
    > {
        Box::pin(async { Ok(vec![]) })
    }
    fn kill_all(
        &self,
        accounts: Vec<andromeda_executor::proto::Account>,
        blocked: bool,
    ) -> andromeda_executor::backend::BoxFut<
        '_,
        Result<andromeda_executor::proto::KillAllOk, BackendError>,
    > {
        Box::pin(async move {
            Ok(andromeda_executor::proto::KillAllOk {
                accounts,
                killed_spawns: 0,
                swept_pids: Some(0),
                remaining: Some(0),
                blocked,
            })
        })
    }
    fn unblock(
        &self,
        _: Vec<andromeda_executor::proto::Account>,
    ) -> andromeda_executor::backend::BoxFut<'_, Result<(), BackendError>> {
        Box::pin(async { Ok(()) })
    }
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<ControlEvent> {
        tokio::sync::broadcast::channel(1).1
    }
}

const SELFTEST_TOOL: &str = r#"
schema = 1
name = "repo_digest"
description = "a digest of a repository"

[entry]
type = "command"
argv = ["./repo-digest", "--json"]

[requires]
network = [".example.org"]

[limits]
wall_seconds = 60
memory_bytes = 268435456
output_bytes = 1048576

[selftest]
argv = ["./repo-digest", "--selftest"]
timeout_seconds = 10
"#;

/// Points the `harness` link at a view whose one tool declares a selftest.
fn selftest_generation(booted: &andromeda_daemon::boot::Booted) {
    let view = booted.paths.home().join("harness.d/selftest-view");
    std::fs::create_dir_all(view.join("tools/repo_digest")).unwrap();
    std::fs::write(view.join("tools/repo_digest/tool.toml"), SELFTEST_TOOL).unwrap();
    let link = booted.paths.harness_view();
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&view, &link).unwrap();
}

/// #387 review M4: `kernel_parts()` gives the tool selftest the kernel's
/// executor (`Booted.executor`): with the service open and no helper, the
/// check is the executor's own refusal through the real runner
/// (`ExecService::start`), not "no executor is open".
#[tokio::test]
async fn kernel_parts_give_the_selftest_the_executor() {
    use andromeda_daemon::reload::CheckPorts as _;
    use andromeda_harness::reload::Check;
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let booted = f.boot().await.unwrap();
    assert!(booted.executor.is_some());
    selftest_generation(&booted);
    let generation = andromeda_core::GenerationId::new(2).unwrap();
    let checked = booted
        .kernel_parts()
        .for_generation(generation)
        .run(
            Check::ToolSelftest("repo_digest".into()),
            Duration::from_secs(10),
        )
        .await;
    booted.stop("test").await;
    let refused = checked.unwrap_err();
    assert!(!refused.contains("no executor"), "{refused}");
    assert!(refused.contains("sandbox"), "{refused}");
}

/// A booted kernel whose posture lets executions run, with a generation
/// whose one tool declares a selftest; the temporary directory the posture
/// reads lives as long as the second value.
async fn ready_for_selftests(f: &Fixture) -> (andromeda_daemon::boot::Booted, tempfile::TempDir) {
    use andromeda_daemon::posture::{Inputs, PostureState};
    use andromeda_env::Trigger;
    let booted = f.boot().await.unwrap();
    let root = tempfile::tempdir_in("/var/tmp").unwrap();
    let table = root.path().join("proc/self/mountinfo");
    std::fs::create_dir_all(table.parent().unwrap()).unwrap();
    std::fs::write(&table, "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n").unwrap();
    let state = PostureState::new(
        Inputs {
            deploy: andromeda_env::overrides::DeployPosture::default(),
            harness_toml: root.path().join("none/harness.toml"),
            identity: andromeda_env::report::IdentityFinding {
                kernel_uid: Some(f.me),
                harness_uid: Some(f.me + 1),
                tool_uid: Some(f.me + 2),
            },
            ours: Vec::new(),
            workspace: Vec::new(),
            host_channel_vsock: false,
            egress_proxy_running: false,
            profile: Err("not needed".into()),
            fs: Arc::new(andromeda_env::hostfs::FixtureFs::new(root.path())),
            sys: Arc::new(andromeda_env::hostfs::RealSys),
        },
        Arc::clone(&booted.context),
        booted.audit.clone(),
    );
    state
        .evaluate(Trigger::Startup, Some(Some(handshake())), Utc::now())
        .await
        .unwrap();
    selftest_generation(&booted);
    (booted, root)
}

/// #387 review M4: the real runner (`ExecService` as `SelftestRunner`)
/// over a helper that plays the run: exit 0 passes; exit 3 fails quoting
/// the end of its stderr; a KILL fails naming the signal. The spawn is the
/// tool's selftest, as the tool account, offline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_selftest_runner_reads_the_executions_end() {
    use andromeda_daemon::selftest::{SelftestRunner, check};
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let (booted, _root) = ready_for_selftests(&f).await;
    let exec = Arc::clone(booted.executor.as_ref().unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut outcomes = Vec::new();
    for (exit_code, signal, stderr) in [
        (Some(0), None, &b""[..]),
        (Some(3), None, &b"digest mismatch\n"[..]),
        (None, Some("KILL"), &b""[..]),
    ] {
        exec.replace_backend(Arc::new(Scripted {
            exit_code,
            signal,
            stderr,
            seen: Arc::clone(&seen),
            hold: None,
        }));
        let runner: &dyn SelftestRunner = &*exec;
        outcomes.push(check(Some(runner), &booted.paths, "repo_digest").await);
    }
    booted.stop("test").await;
    assert_eq!(outcomes[0], Ok(()));
    let failed = outcomes[1].clone().unwrap_err();
    assert!(
        failed.contains('3') && failed.contains("digest mismatch"),
        "{failed}"
    );
    assert!(outcomes[2].is_err(), "{:?}", outcomes[2]);
    let spawned = seen.lock().unwrap();
    assert_eq!(spawned.len(), 3);
    assert_eq!(spawned[0].args, ["--selftest"]);
    assert!(
        spawned[0].program.ends_with("repo-digest"),
        "{}",
        spawned[0].program
    );
    // A tool run's environment (ExecOrigin::KernelTool, #402): its own
    // private HOME, never the shared tool home, and no Python user site, so
    // a tool that needs a writable HOME fails at its Tool change.
    for run in spawned.iter() {
        let home = std::path::Path::new(&run.env["HOME"]);
        assert!(
            home.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("andromeda-tool-home-"),
            "{}",
            home.display()
        );
        assert_eq!(
            run.env.get("PYTHONNOUSERSITE").map(String::as_str),
            Some("1")
        );
        for name in andromeda_executor::service::TOOL_RUN_UNSET {
            assert!(!run.env.contains_key(name), "{name}");
        }
    }
}

/// Release item 44: a kernel that starts while another's tool run holds its
/// private HOME leaves that HOME alone. Each instance has its own parent in
/// the temporary directory; with one shared parent, the starting kernel's
/// sweep of leftover HOMEs removed the other's live one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_starting_kernel_leaves_another_instances_run_homes_alone() {
    use andromeda_daemon::selftest::{SelftestRunner, check};
    let (Some(a), Some(b)) = (
        Fixture::new_in(Path::new("/var/tmp")),
        Fixture::new_in(Path::new("/var/tmp")),
    ) else {
        return;
    };
    let (booted, _root) = ready_for_selftests(&a).await;
    let exec = Arc::clone(booted.executor.as_ref().unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hold = Arc::new(tokio::sync::Notify::new());
    exec.replace_backend(Arc::new(Scripted {
        exit_code: Some(0),
        signal: None,
        stderr: b"",
        seen: Arc::clone(&seen),
        hold: Some(Arc::clone(&hold)),
    }));
    let paths = booted.paths.clone();
    let run = tokio::spawn({
        let exec = Arc::clone(&exec);
        async move {
            let runner: &dyn SelftestRunner = &*exec;
            check(Some(runner), &paths, "repo_digest").await
        }
    });
    let home = loop {
        if let Some(spawn) = seen.lock().unwrap().first() {
            break std::path::PathBuf::from(&spawn.env["HOME"]);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(home.is_dir(), "{}", home.display());
    // Another kernel starts while the run holds its HOME.
    let other = b.boot().await.unwrap();
    assert!(
        home.is_dir(),
        "the other kernel's start removed {}",
        home.display()
    );
    hold.notify_one();
    assert_eq!(run.await.unwrap(), Ok(()));
    // Removed with the job, which ends just after the caller saw the exit.
    for _ in 0..100 {
        if !home.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!home.exists(), "removed when the run ended");
    other.stop("test").await;
    booted.stop("test").await;
}

/// Release item 44: the kernel's parent of tool-run HOMEs is its own (named
/// after its state volume, kernel-owned, 0711) and the same across its
/// restarts, so an empty HOME a killed kernel left is swept at the next
/// start; one someone else made first under that name is not used, and the
/// fresh random parent used instead goes at the next start.
#[tokio::test]
async fn the_kernels_run_home_parent_is_its_own_and_swept_at_the_next_start() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let homes = |dir: &Path| {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    };
    let first = f.boot().await.unwrap();
    let paths = first.paths.clone();
    first.stop("test").await;
    // The parent this volume's kernel uses: the one its sweep reaches.
    let digest = {
        use sha2::{Digest as _, Sha256};
        let d = Sha256::digest(
            paths
                .kernel_dir()
                .join("exec")
                .as_os_str()
                .as_encoded_bytes(),
        );
        d.iter().take(8).fold(String::new(), |mut name, b| {
            use std::fmt::Write as _;
            let _ = write!(name, "{b:02x}");
            name
        })
    };
    let parent = std::env::temp_dir().join(format!("andromeda-tool-homes-{digest}"));
    let meta = std::fs::metadata(&parent).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o711);
    assert_eq!(meta.uid(), f.me);
    // What a killed kernel would leave: an empty HOME in it.
    std::fs::create_dir(parent.join("andromeda-tool-home-left")).unwrap();
    let second = f.boot().await.unwrap();
    assert!(
        homes(&parent).is_empty(),
        "{:?} left in {}",
        homes(&parent),
        parent.display()
    );
    second.stop("test").await;
    // #465 review minor 2: the name taken by something else, here a
    // symlink to a directory of the kernel's (so a check that followed it
    // would take it for the kernel's parent). It is not followed (the
    // directory's mode stays), a fresh random parent is used and recorded,
    // and the next start removes it and its record (00 §8).
    let target = paths.kernel_dir().join("exec").join("squat-target");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_dir(&parent).unwrap();
    std::os::unix::fs::symlink(&target, &parent).unwrap();
    let record = paths.kernel_dir().join("exec").join("tool-homes");
    let third = f.boot().await.unwrap();
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    let random = std::path::PathBuf::from(std::fs::read_to_string(&record).unwrap().trim());
    assert_ne!(random, parent);
    assert!(
        random.starts_with(std::env::temp_dir()),
        "{}",
        random.display()
    );
    let meta = std::fs::symlink_metadata(&random).unwrap();
    assert!(meta.is_dir() && meta.uid() == f.me);
    assert_eq!(meta.permissions().mode() & 0o7777, 0o711);
    third.stop("test").await;
    std::fs::remove_file(&parent).unwrap();
    let fourth = f.boot().await.unwrap();
    assert!(!random.exists(), "the random parent goes at the next start");
    assert!(!record.exists(), "and its record");
    fourth.stop("test").await;
    // Nothing of this test stays in the temp directory.
    let _ = std::fs::remove_dir(&parent);
}

/// Release item 57: the health body says why runs that need the tool
/// account's home would be refused (`executor.tool_home`, T06 §4.12.2 step 7): the
/// fixture's home belongs to the test user, not the fixture's tool account,
/// so `wrong_owner`; once it is gone, `missing`. `null` (the home in
/// place) needs a home the fixture's tool account owns, which an
/// unprivileged test cannot make: no test checks it yet.
#[tokio::test]
async fn the_tool_accounts_home_is_named_in_health() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let kernel = f.boot().await.unwrap();
    assert!(kernel.executor.is_some());
    let router = kernel.control_router();
    let (status, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(status, 200);
    assert_eq!(health["executor"]["tool_home"], "wrong_owner", "{health}");
    std::fs::remove_dir(kernel.paths.workspace().join(".home")).unwrap();
    let (_, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(health["executor"]["tool_home"], "missing", "{health}");
    assert_eq!(health["executor"]["open"], true, "{health}");
    kernel.stop("test").await;
}
