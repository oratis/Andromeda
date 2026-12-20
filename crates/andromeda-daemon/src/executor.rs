//! The executor service inside `andromedad` (T06-10, T06 §4.12; Track B,
//! coordinator 2026-12-12): Track B's `ExecService` over startup step 7's
//! [`HelperLink`], filling [`crate::boot::Booted::exec`] for `/v2/exec`
//! (Track C's routes) and the kernel's own runs (T08's package step and
//! `packages.present`).
//!
//! - **The backend** ([`LinkBackend`]) takes the helper's client from the
//!   link on every call, as the stop hooks do, so a reconnect needs no
//!   swap; without a helper every call is `sandbox_unavailable`. Its
//!   capabilities are the connection's handshake, and a spawn requires the
//!   link's floor (every mechanism any handshake on it reported), this
//!   handshake and the latest report, as step 13's services do (#320,
//!   #349 review). A helper that lacks one of them, by a push or a
//!   reconnect to a weaker one, is no sandbox: executions are refused
//!   (`sandbox_unavailable`), never run with less.
//! - **The context** ([`KernelExec`]) is the kernel context's snapshot:
//!   the stop flag, the posture and its digest, the generation, and the
//!   `[exec]` and `[ceiling]` rules of the generation in force.
//! - **Authorization** stays with the callers: the harness's executions
//!   name the call T02 allowed (`ExecOrigin::Authorized`, checked against
//!   the session service's calls), an operator's are the operator's, and
//!   the kernel's own runs are `ExecOrigin::Kernel`.
//! - **A new personal mount** ([`kill_on_new_mounts`]): every execution
//!   whose sandbox was decided without it ends `posture_changed` (T06
//!   §4.14), at once; the services' restart waits for the mount table to
//!   settle (`start::restart_on_new_mounts`), an execution is not let read
//!   the mount meanwhile.
//! - **Egress** (T06 §4.9.3): `allowlist` and `full` executions get an
//!   `exec-*` credential from the egress proxy behind step 10's listener
//!   ([`Parts::egress`], the table the proxy authenticates against): an
//!   authorized `allowlist` the envelope's `Network` hosts when it was
//!   decided, an operator's or the kernel's own (package installs,
//!   selftests) the current generation's `[[egress]]` at each connection
//!   (`EgressGrant::Live`, [`crate::gateway::RulesEgress`]).
//! - **Not yet**: the deployment configuration's `[executor]` section (T06
//!   §5) is not parsed: its defaults apply.

use std::sync::Arc;

use andromeda_core::{GenerationId, NetworkNeed, Posture, PostureKind};
use andromeda_executor::backend::{BackendError, BoxFut, SandboxBackend};
use andromeda_executor::profile::{self, PathContext, ProfileSet};
use andromeda_executor::proto::{
    Account, AptRequest, HelperCapabilities, KillAllOk, LiveSpawn, ProfileName, Requirements,
    SpawnId, SpawnRequest,
};
use andromeda_executor::spawner::{ControlEvent, ProcessConnection, SpawnerClient};
use andromeda_executor::store::{
    AuditEvent, AuditSink, ExecContext, ExecRules, PolicyLimits, StoreError,
};
use andromeda_executor::{ExecConfig, ExecService};
use andromeda_policy::RuleSet;
use andromeda_runtime::sessions::{KernelContext as _, SessionService};
use andromeda_runtime::{AuditLog, Durability};
use chrono::Utc;
use tokio::sync::broadcast;

use crate::kernel::BootContext;
use crate::posture::HelperLink;

/// T06 §5's `[executor]` defaults, until the section is parsed.
pub mod defaults {
    use std::time::Duration;

    pub const MAX_CONCURRENT_EXEC_PER_SESSION: usize = 4;
    pub const KILL_GRACE: Duration = Duration::from_secs(5);
    pub const KEEPALIVE: Duration = Duration::from_secs(15);
    pub const AUTHORIZATION_TTL_SECONDS: i64 = 300;
    pub const SPILL_MAX_BYTES: u64 = 256 * 1024 * 1024;
    pub const SPILL_RETENTION: Duration = Duration::from_secs(24 * 3600);
    /// T06 §4.12.6: the client gives up after 120 s.
    pub const CLIENT_STALL: Duration = Duration::from_secs(120);
    /// T06 §4.12.10.
    pub const SPAWN_TIMEOUT: Duration = Duration::from_secs(30);
    /// How long a finished execution answers `/signal`.
    pub const RETENTION: Duration = Duration::from_secs(600);
}

/// Step 7's helper link as the executor's backend (see the module).
pub struct LinkBackend {
    link: HelperLink,
    /// `subscribe` never takes a client's control events: `maintain` must
    /// be their first subscriber (#313). `ExecService` does not use them.
    events: broadcast::Sender<ControlEvent>,
}

impl LinkBackend {
    #[must_use]
    pub fn new(link: HelperLink) -> Self {
        Self {
            link,
            events: broadcast::channel(1).0,
        }
    }

    fn client(&self) -> Result<Arc<SpawnerClient>, BackendError> {
        self.link.current().ok_or(BackendError::Unavailable)
    }

    /// What a spawn requires now ([`crate::start::require_reported`] over
    /// the link's floor and `built`), or `None` when the helper's latest
    /// report lacks some of it. Only the latest report is checked, as for
    /// services (`start.rs`): a helper that gained a mechanism since its
    /// handshake has it (#349 review).
    fn required(&self, built: Requirements) -> Option<Requirements> {
        let handshake = self.link.handshake()?;
        let reported = self
            .link
            .reported()
            .unwrap_or_else(|| Arc::clone(&handshake));
        let floor = self.link.floor();
        let built = Requirements {
            landlock: built.landlock || floor.landlock,
            seccomp: built.seccomp || floor.seccomp,
            cgroup: built.cgroup || floor.cgroup,
        };
        let require = crate::start::require_reported(built, Some(&handshake), Some(&reported));
        crate::start::missing(require, &reported)
            .is_empty()
            .then_some(require)
    }
}

impl SandboxBackend for LinkBackend {
    fn name(&self) -> String {
        self.link
            .handshake()
            .map_or_else(|| "none".to_owned(), |caps| caps.backend.clone())
    }

    /// The connection's handshake, or none while the helper lacks part of
    /// the floor (see the module).
    fn capabilities(&self) -> Option<HelperCapabilities> {
        self.required(Requirements {
            landlock: false,
            seccomp: false,
            cgroup: false,
        })?;
        self.link.handshake().map(|caps| (*caps).clone())
    }

    fn spawn(
        &self,
        mut request: SpawnRequest,
    ) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async move {
            let client = self.client()?;
            request.require = self
                .required(request.require)
                .ok_or(BackendError::Unavailable)?;
            Ok(client.spawn(request).await?)
        })
    }

    fn apt(&self, request: AptRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async move { Ok(self.client()?.apt(request).await?) })
    }

    fn attach(&self, id: SpawnId) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async move { Ok(self.client()?.attach(id).await?) })
    }

    fn list(&self) -> BoxFut<'_, Result<Vec<LiveSpawn>, BackendError>> {
        Box::pin(async move { Ok(self.client()?.list().await?) })
    }

    fn kill_all(
        &self,
        accounts: Vec<Account>,
        block_new: bool,
    ) -> BoxFut<'_, Result<KillAllOk, BackendError>> {
        Box::pin(async move { Ok(self.client()?.kill_all(&accounts, block_new).await?) })
    }

    fn unblock(&self, accounts: Vec<Account>) -> BoxFut<'_, Result<(), BackendError>> {
        Box::pin(async move { Ok(self.client()?.unblock(&accounts).await?) })
    }

    fn subscribe(&self) -> broadcast::Receiver<ControlEvent> {
        self.events.subscribe()
    }
}

/// The kernel context as the executor reads it (see the module).
pub struct KernelExec {
    context: Arc<BootContext>,
}

impl KernelExec {
    #[must_use]
    pub const fn new(context: Arc<BootContext>) -> Self {
        Self { context }
    }
}

impl ExecContext for KernelExec {
    fn stopped(&self) -> bool {
        self.context.snapshot().stopped
    }

    fn posture(&self) -> Posture {
        (*self.context.snapshot().posture).clone()
    }

    fn posture_digest(&self) -> String {
        self.context.snapshot().posture_digest.clone()
    }

    fn generation(&self) -> GenerationId {
        self.context.snapshot().generation
    }

    fn rules(&self) -> ExecRules {
        let snapshot = self.context.snapshot();
        exec_rules(&snapshot.rules, snapshot.posture.kind)
    }
}

/// T02's `[exec]` and `[ceiling]` as `ExecService` enforces them. Without
/// an `[exec]` section the default profile is the factory one and the
/// ceiling is the maximum.
#[must_use]
pub fn exec_rules(rules: &RuleSet, kind: PostureKind) -> ExecRules {
    let compiled = rules.compiled();
    let limits = |l: &andromeda_policy::rules::schema::ExecLimits| PolicyLimits {
        wall_seconds: l.wall_seconds,
        memory_bytes: l.memory_bytes,
        max_processes: l.max_processes,
        output_bytes: l.output_bytes,
    };
    let ceiling = limits(&compiled.ceiling.exec);
    let (default_profile, max) = compiled.exec.as_ref().map_or_else(
        || (profile::DEFAULT_PROFILE.to_owned(), ceiling),
        |exec| (exec.default_profile.clone(), limits(&exec.max)),
    );
    let max_network: NetworkNeed = match kind {
        PostureKind::Disposable => compiled.ceiling.exec_max_network.disposable,
        PostureKind::Personal => compiled.ceiling.exec_max_network.personal,
    };
    ExecRules {
        // The rules compiled only with a valid profile name (T02 §4.7).
        default_profile: ProfileName::new(&default_profile)
            .or_else(|_| ProfileName::new(profile::DEFAULT_PROFILE))
            .unwrap_or_else(|_| unreachable!("the factory profile name is valid")),
        max,
        ceiling,
        max_network,
    }
}

/// T03's audit log as the executor's sink.
pub struct ExecAudit {
    log: AuditLog,
}

impl ExecAudit {
    #[must_use]
    pub const fn new(log: AuditLog) -> Self {
        Self { log }
    }
}

impl AuditSink for ExecAudit {
    fn append(&self, event: AuditEvent) -> BoxFut<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let mut record =
                andromeda_runtime::AuditEvent::new(event.kind, event.principal, event.summary);
            record.session = event.session;
            record.call = event.call;
            record.data = event.data;
            self.log
                .append(record, Durability::Sync, Utc::now())
                .await
                .map_err(|e| StoreError::Unavailable(e.to_string()))
        })
    }
}

/// T06 §4.14: on each posture with personal mounts, end the executions
/// whose sandbox was decided without one of them
/// ([`ExecService::posture_changed`]). Runs until the posture's sender is
/// dropped (the daemon's life).
#[must_use = "the watcher runs until the posture's sender is dropped; abort it to stop it sooner"]
pub fn kill_on_new_mounts(
    mut changes: tokio::sync::watch::Receiver<Option<crate::posture::PostureChange>>,
    exec: Arc<ExecService>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let mounts: Vec<std::path::PathBuf> = changes
                .borrow_and_update()
                .as_ref()
                .map(|c| c.posture.personal_mounts.clone())
                .unwrap_or_default();
            if !mounts.is_empty() {
                let killed = exec.posture_changed(&mounts).await;
                if killed > 0 {
                    tracing::warn!(killed, "new personal mounts: executions ended (T06 §4.14)");
                }
            }
            if changes.changed().await.is_err() {
                return;
            }
        }
    })
}

/// The tool account's `HOME` (T06 §10 #6), kept with the workspace: the
/// executor runs tools there, and the package step plans npm, pip and
/// cargo installs into it.
#[must_use]
pub fn tool_home(paths: &andromeda_core::Paths) -> std::path::PathBuf {
    paths.workspace().join(".home")
}

/// Whether `exec` runs with the egress proxy (T06-11): its own
/// `ExecConfig.egress`, which boot sets from the model gateway's listener
/// (#400). The one place that says so: the package step (`ExecPackages`)
/// and V11 (`KernelChecks`) both read it, so npm, pip and cargo installs
/// are refused at proposal exactly when the step could not run them (#380
/// review), and both open together.
#[must_use]
pub fn egress_proxy(exec: &ExecService) -> bool {
    exec.egress().is_some()
}

/// What the executor service is made of at startup.
pub struct Parts<'a> {
    pub paths: &'a andromeda_core::Paths,
    pub config: &'a crate::config::DeploymentConfig,
    pub accounts: &'a crate::accounts::ResolvedAccounts,
    pub context: Arc<BootContext>,
    pub sessions: SessionService,
    pub audit: AuditLog,
    pub helper: HelperLink,
    /// Step 10's egress proxy: its credentials and where it listens.
    /// `None` without one (no proxy variables are injected then).
    pub egress: Option<andromeda_executor::EgressConfig>,
}

/// A generation tool's entry for its execution's egress (T06 §4.9.3,
/// T02-15): T08's `tool_by_program` against the current generation, its
/// manifest read from that generation's own sealed view. The hosts come
/// from the manifest's `requires.network`, never from the call; `deny_host`
/// and the forbidden ranges still apply at each connection.
pub struct KernelTools {
    paths: andromeda_core::Paths,
}

impl KernelTools {
    #[must_use]
    pub fn new(paths: andromeda_core::Paths) -> Self {
        Self { paths }
    }
}

impl andromeda_executor::ToolLookup for KernelTools {
    /// In the generation the execution was authorized in (#402 review:
    /// the store's current one may already be the next, during its
    /// verification). Only a program under `harness/tools/` opens the store:
    /// any other execution (`/usr/bin/git`) is not a tool, without I/O.
    fn tool(
        &self,
        program: &std::path::Path,
        generation: GenerationId,
    ) -> Result<Option<andromeda_executor::ToolExec>, String> {
        if !program.starts_with(self.paths.harness_view().join("tools")) {
            return Ok(None);
        }
        let store = andromeda_harness::store::GenerationStore::open(&self.paths.generations_dir())
            .map_err(|e| e.to_string())?;
        let layout = andromeda_harness::view::Layout::of(&self.paths);
        let Some(facts) =
            andromeda_harness::tool_exec::tool_by_program(&store, &layout, generation, program)
                .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        Ok(Some(andromeda_executor::ToolExec {
            hosts: facts.network.iter().filter_map(allowlist_entry).collect(),
            sealed_program: facts.sealed_program,
            argv: facts.argv,
            // T09's tool_call runs a tool in the workspace.
            cwd: self.paths.workspace(),
        }))
    }
}

/// A host pattern in the egress allowlist's string form (T02 `egress`):
/// `host`, or `.suffix` for any subdomain; no port (a manifest's
/// `requires.network` names hosts only).
fn allowlist_entry(pattern: &andromeda_core::HostPattern) -> Option<String> {
    let wire = serde_json::to_value(pattern).ok()?;
    wire.get("host")
        .or_else(|| wire.get("suffix"))?
        .as_str()
        .map(str::to_owned)
}

/// The prefix of an instance's parent of tool-run HOMEs, in the system
/// temporary directory.
const TOOL_HOMES_PREFIX: &str = "andromeda-tool-homes-";

/// The parent of this kernel's tool-run HOMEs (#402; release item 44), in
/// the system temporary directory: kernel-owned and 0711 (the tool account
/// passes through it to its HOME, and can neither list it nor make anything
/// in it). Named after the state volume (`andromeda-tool-homes-` and a
/// digest of `kernel/exec`), so no other kernel on the host (another
/// volume, a test's) shares it and the executor's sweep of leftover HOMEs
/// when it opens removes nothing of theirs: with one shared parent, a
/// starting kernel removed another's live HOMEs. One volume has one kernel
/// at a time (its lock), and restarts reuse the name, so what a killed
/// kernel left is swept there. A name someone else made first (not a
/// kernel-owned directory) is not used: a fresh random one is, recorded in
/// `kernel/exec/tool-homes` and removed at the next start.
fn tool_run_homes(
    record_dir: &std::path::Path,
    kernel_uid: u32,
) -> Result<std::path::PathBuf, String> {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::fs::MetadataExt as _;
    let tmp = std::env::temp_dir();
    let ours = |dir: &std::path::Path| {
        std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.uid() == kernel_uid)
    };
    // 0711 on the directory itself, opened without following a symlink
    // and checked to be the kernel's (#465 re-review: not a chmod by path).
    let own = |dir: &std::path::Path| -> std::io::Result<()> {
        use rustix::fs::{Mode, OFlags};
        let fd = rustix::fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        if rustix::fs::fstat(&fd)?.st_uid != kernel_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "not the kernel's",
            ));
        }
        Ok(rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o711))?)
    };
    let make = |dir: &std::path::Path| -> std::io::Result<()> {
        std::fs::create_dir(dir)?;
        // The mode after: `mkdir`'s goes through the umask.
        own(dir)
    };
    // A random parent an earlier start fell back to.
    let record = record_dir.join("tool-homes");
    if let Ok(previous) = std::fs::read_to_string(&record) {
        let previous = std::path::PathBuf::from(previous.trim());
        let named = previous.parent() == Some(tmp.as_path())
            && previous
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(TOOL_HOMES_PREFIX));
        if named && ours(&previous) {
            for entry in std::fs::read_dir(&previous).into_iter().flatten().flatten() {
                let _ = std::fs::remove_dir(entry.path());
            }
            let _ = std::fs::remove_dir(&previous);
        }
        let _ = std::fs::remove_file(&record);
    }
    // Nothing is made or changed in a temporary directory whose entries
    // another account could replace: the executor then refuses the runs
    // that need a private HOME, saying why (#465 re-review).
    if let Err(why) = andromeda_executor::service::holds_entries_safely(&tmp, kernel_uid) {
        tracing::warn!(%why, "the tool runs' HOME parent is not made");
        return Ok(tmp.join(format!("{TOOL_HOMES_PREFIX}unsafe-temporary-directory")));
    }
    let digest = Sha256::digest(record_dir.as_os_str().as_encoded_bytes());
    let name = digest.iter().take(8).fold(String::new(), |mut name, b| {
        use std::fmt::Write as _;
        let _ = write!(name, "{b:02x}");
        name
    });
    let dir = tmp.join(format!("{TOOL_HOMES_PREFIX}{name}"));
    match make(&dir) {
        Ok(()) => return Ok(dir),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && ours(&dir) => {
            own(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            return Ok(dir);
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            tracing::warn!(dir = %dir.display(), "the tool-run HOMEs' parent is not the kernel's: a fresh one is used");
        }
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    for _ in 0..8 {
        let dir = tmp.join(format!(
            "{TOOL_HOMES_PREFIX}{}",
            uuid::Uuid::new_v4().simple()
        ));
        match make(&dir) {
            Ok(()) => {
                // Unrecorded, nothing would remove it (#465 review NOTE).
                if let Err(e) = std::fs::write(&record, format!("{}\n", dir.display())) {
                    let _ = std::fs::remove_dir(&dir);
                    return Err(format!("{}: {e}", record.display()));
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        }
    }
    Err(format!(
        "no directory for tool-run HOMEs in {}",
        tmp.display()
    ))
}

/// Open the executor service over step 7's link (see the module). It
/// settles what a previous instance left in its in-flight table
/// (`exec.finished`, `orphaned`).
///
/// # Errors
/// Its directories cannot be made, or the audit log refuses a record.
pub async fn open(parts: Parts<'_>) -> Result<ExecService, String> {
    let paths = parts.paths;
    let spill_dir = paths.cache_dir().join("exec");
    let inflight_dir = paths.kernel_dir().join("exec");
    for (dir, mode) in [(&spill_dir, 0o750), (&inflight_dir, 0o700)] {
        crate::boot::create_dirs(dir, mode).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    // Spill files get the harness's group (T06 §4.12.7), so LISA can read
    // an execution's full output; `LISA_HOME`'s group is that group. Without
    // it (`andromeda-init` makes it) they stay the kernel's alone.
    let spill_gid = std::fs::metadata(paths.lisa_home())
        .map(|m| std::os::unix::fs::MetadataExt::gid(&m))
        .ok();
    let config = ExecConfig {
        max_concurrent_exec: usize::try_from(parts.config.limits.max_concurrent_exec)
            .unwrap_or(usize::MAX),
        max_concurrent_exec_per_session: defaults::MAX_CONCURRENT_EXEC_PER_SESSION,
        kill_grace: defaults::KILL_GRACE,
        keepalive: defaults::KEEPALIVE,
        authorization_ttl: chrono::Duration::seconds(defaults::AUTHORIZATION_TTL_SECONDS),
        spill_max_bytes: defaults::SPILL_MAX_BYTES,
        spill_retention: defaults::SPILL_RETENTION,
        spill_gid,
        client_stall: defaults::CLIENT_STALL,
        spawn_timeout: defaults::SPAWN_TIMEOUT,
        retention: defaults::RETENTION,
        spill_dir,
        inflight_path: inflight_dir.join("inflight.json"),
        control_socket: parts.config.control_socket(paths),
        tool_account: parts.config.accounts.tool.clone(),
        tool_home: tool_home(paths),
        tool_uid: Some(parts.accounts.tool),
        kernel_uid: parts.accounts.kernel,
        egress: parts.egress,
        tools: Some(Arc::new(KernelTools::new(paths.clone()))),
        // A tool's own run gets a private HOME under this instance's own
        // parent in the system temporary directory (#402, release item 44).
        tool_run_homes: tool_run_homes(&inflight_dir, parts.accounts.kernel)?,
    };
    let profiles = ProfileSet::from_texts(
        profile::builtin::FACTORY,
        &PathContext {
            paths: paths.clone(),
            tool_uid: parts.accounts.tool,
        },
    );
    ExecService::open(
        Arc::new(LinkBackend::new(parts.helper)),
        profiles,
        Arc::new(KernelExec::new(parts.context)),
        Arc::new(crate::calls::SessionCalls::new(parts.sessions)),
        Arc::new(ExecAudit::new(parts.audit)),
        config,
    )
    .await
    .inspect(|service| {
        if let Some(why) = service.tool_run_homes_unusable() {
            tracing::warn!(%why, "the tool runs' HOME parent is unusable: tool runs are refused");
        }
    })
    .map_err(|e| e.to_string())
}
