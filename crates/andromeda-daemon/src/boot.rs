//! The v2 startup and shutdown sequence (T04 §4.3, T04-4).
//!
//! [`boot`] runs steps 1–6, 8 (below; it also reads the generation's
//! budgets), 9, and 10: the secret store, the model gateway bound on
//! `[listen] gateway` (`gateway::ModelGateway`), and the session service;
//! then step 7: the link to the privileged helper and the posture (T07,
//! [`crate::posture`]; it goes into the context the session service
//! decides against, so it comes after it). Step 11 is the gateway's part
//! of every start of `lisa`: a new token, the previous one revoked
//! (`gateway::LisaTokens`, step 13's `LisaEnvSource`). [`Booted::serve`]
//! runs step 12, serves the gateway, runs step 13 (the supervisor,
//! [`Booted::start_services`], spawning through the helper link; each
//! start of `lisa` after T11 §4.2.4's P1–P4, P2–P4 being T04-11's
//! [`crate::drift`]) and step 14 (the scheduler, [`Booted::start_scheduler`],
//! only with step 13's supervisor, each run after the same preflight; the
//! pid file; `READY=1` to `$NOTIFY_SOCKET`, [`crate::ready`]), scans for
//! drift (T08 §4.9), keeps the helper link and the posture current, and
//! shuts down within init's 30 s ([`SERVICES_SHUTDOWN`] has the budget).
//! Every refusal is a [`StartupFailure`] in the F07 §3.5 shape, also
//! written to `logs/startup-failure.json` once the layout is known. There
//! is no path that continues in a weaker configuration.
//!
//! Step 8 follows F07 §4.1 ([`crate::start_recovery`]): an interrupted
//! apply recovered before anything reads the LISA tree or the view, the
//! current generation activated (the first, or a factory update, audited
//! as `generation.activated`), and the boot counter, whose boot loop
//! enters safe mode so the decision after it falls back to `good`.
//!
//! No step is pending (coordinator, 2026-12-13):
//! `daemon.started.data.pending_steps` is empty. The current generation's
//! verification at the start runs once the kernel serves
//! ([`crate::activation::verify_at_start`]). When the current generation
//! cannot be materialized the start refuses (`no_usable_generation`) and
//! names the way back, `rescue rollback --last-good`, which works on a
//! damaged current (T08 §4.10); falling back by itself, through the #244
//! gate, is left for v0.3.
//!
//! After step 8, before step 9, the safe-mode marker is read (T04-12), and
//! the rollback to `good` it allows is T08-11's fallback
//! ([`crate::fallback`]): [`Booted::held`] is what step 13 must not start,
//! and after a rollback it made, step 13 calls `SafeMode::lisa_ready` once
//! LISA is ready. The executor service over the helper (T06-10,
//! [`crate::executor`]) is not a step of its own: it opens right after
//! step 7, over its helper link, and serves `/v2/exec` and the kernel's
//! own runs.

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use andromeda_core::{GenerationId, InstallLayout, Paths, Principal, SigningKey, key_id};
use andromeda_policy::{PathVars, PolicyEngine, RuleSet, RuleSource};
use andromeda_runtime::audit::AUDIT_LOG;
use andromeda_runtime::sessions::{
    IndexEntry, Ports, RecoveryReport, SessionConfig, SessionDirs, SessionService,
};
use andromeda_runtime::usage::LEDGER_LOG;
use andromeda_runtime::volume::{self, MigrationError, VolumeStatus};
use andromeda_runtime::{
    AuditError, AuditEvent, AuditLog, AuditSettings, CapabilityAdmission, ChainStatus, Durability,
    FileTaskStore, LogId, OnBrokenChain, Recovery, TaskService, UsageStore, Writer, WriterConfig,
    open_audit, open_ledger,
};
use axum::Json;
use axum::extract::State;
use axum::routing::{MethodRouter, get};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::accounts::{self, AccountDb, ResolvedAccounts};
use crate::config::{self, DeploymentConfig, LoadedConfig, TrustedOwner};
use crate::endpoints::{self, ENDPOINTS, Guard};
use crate::listen::{self, Identifier};
use crate::peer::ListenerKind;
use crate::startup::{StartupFailure, Step};

/// How long requests in flight may take once shutdown starts (T04 §4.3).
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// How long the shutdown gives the scheduler (T04-9): its runs killed,
/// their tokens revoked and sessions closed, and what is still running
/// then given back by the scheduler itself. It runs alongside the
/// requests' [`SHUTDOWN_GRACE`], not after it.
pub const SCHEDULER_SHUTDOWN: Duration = Duration::from_secs(5);
/// How long the shutdown waits for the services, in all (T04 §4.6).
///
/// Init gives the daemon 30 s after TERM (T12 §4.6; `TimeoutStopSec=30`).
/// The shutdown keeps to it: the scheduler, the requests and the
/// background tasks together (5 s), then the services (this), then LISA's
/// token revoked (its retries take 0.6 s) and the gateway drained
/// (`gateway::DRAIN_LIMIT` twice, 4 s), then `daemon.stopping`: at most
/// about 25 s.
pub const SERVICES_SHUTDOWN: Duration = Duration::from_secs(15);

/// How long a start that is asked to stop may go on (T04 §4.3): most end
/// within a second or two, and init gives the whole 30 s after TERM.
pub const STOPPED_START_GRACE: Duration = Duration::from_secs(10);

/// How often [`Booted::maintain`] runs while serving (T03 §4.9.4).
pub const MAINTAIN_EVERY: Duration = Duration::from_secs(60);

/// The steps this build does not run yet (none: see the module doc).
pub const PENDING_STEPS: [u8; 0] = [];

/// The file under `kernel/keys/` that holds the kernel's Ed25519 seed.
pub const SIGNING_KEY_FILE: &str = andromeda_runtime::sessions::SIGNING_KEY_FILE;

/// What the process brings to startup; tests substitute each part.
pub struct BootEnv {
    pub layout: InstallLayout,
    /// Who must own the deployment configuration (root in production).
    pub config_owner: TrustedOwner,
    pub accounts: Box<dyn AccountDb>,
    /// The effective UID of this process.
    pub uid: u32,
    pub now: DateTime<Utc>,
}

/// The kernel's signing key (T01 §4.14).
#[derive(Clone)]
pub struct KernelKey {
    pub key: SigningKey,
    pub id: String,
    /// Generated by this start (first start, or after a factory reset).
    pub generated: bool,
}

impl std::fmt::Debug for KernelKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelKey")
            .field("id", &self.id)
            .field("generated", &self.generated)
            .finish_non_exhaustive()
    }
}

/// What steps 6's storage recovery found (`daemon.started.data.recovered`).
#[derive(Debug, Clone)]
pub struct Recovered {
    pub audit_truncated_bytes: u64,
    pub audit_chain: ChainStatus,
    pub ledger_truncated_bytes: u64,
    pub ledger_reserves_settled: usize,
    pub sessions: RecoveryReport,
}

/// A kernel that passed steps 1–6 and 9.
pub struct Booted {
    pub paths: Paths,
    pub config: DeploymentConfig,
    pub accounts: Arc<ResolvedAccounts>,
    pub volume: VolumeStatus,
    pub key: KernelKey,
    pub writer: Writer,
    pub audit: AuditLog,
    pub usage: UsageStore,
    pub sessions: SessionDirs,
    /// Open sessions for the session service (T03 §4.9.1).
    pub index: Vec<IndexEntry>,
    pub recovered: Recovered,
    pub rules: Arc<RuleSet>,
    /// The v0.1 task API (`/v1/tasks…`, T04-5) over `kernel/tasks/`, with
    /// the v1 policy derived from `rules` (T03 §4.6).
    pub tasks: TaskService,
    /// T04-10: the approval broker over `kernel/approvals/` (also the
    /// session service's approval port).
    pub approvals: crate::approvals::ApprovalBroker,
    /// The session service's kernel context (T04-4 part 2): replaced as
    /// steps 7 and 8 land.
    pub context: Arc<crate::kernel::BootContext>,
    /// The session service (T03 §4.7, T04-4 part 2). `Some` after every
    /// start that returns; an `Option` so routes can be built in tests
    /// before it.
    pub session_service: Option<SessionService>,
    /// The origin check of a decision (F04 §6.2.2):
    /// [`crate::origin::agent_surface`]. Tests, whose requests carry no
    /// peer PID, replace it.
    pub origin_check: crate::approvals_api::OriginCheck,
    /// T08-7: the change service and what `/v2/changes` needs.
    pub changes: crate::change_routes::ChangesState,
    /// The applier `/v2/changes/{id}/apply` uses: not wired until the
    /// production applier is put in (`applier.set(…)`, T08-7 part 2).
    pub applier: crate::change_routes::ApplierSlot,
    /// Step 10: the secret store (T05; the registry is the gateway's,
    /// `ModelGateway::gateway`, which a reload replaces). Not public: the store's unaudited `put`/`delete` are reached only
    /// through the audited endpoints.
    secrets: Arc<andromeda_gateway::SecretStore>,
    pub started_at: DateTime<Utc>,
    /// The emergency-stop flag the guard reads (and the scheduler, once
    /// wired). The gateway is told by the stop's hooks instead, and starts
    /// stopped when this is set at start (T05 §4.9).
    pub stopped: Arc<AtomicBool>,
    /// T04-8: `stop-all` and `resume`, over `kernel/stopped`.
    pub emergency: Arc<crate::stop::EmergencyStop>,
    /// Safe mode (T04-12, F07 §4.3): the marker as loaded, kept current.
    pub safe_mode: crate::safe_mode::SafeMode,
    /// What step 13 must do about the marker found at this start: the
    /// services it must not start (T04-12). After `Recovered`, step 13
    /// calls `safe_mode.lisa_ready()` once LISA is ready: that ends safe
    /// mode (F07 §4.3 step 2, `lisa.health`).
    pub held: crate::safe_mode::AtStart,
    /// What step 8 found of the changes interrupted applies left, for
    /// T08-7's `ChangeService` to settle their records once it is open
    /// (`ChangeService::recovered`, Track A).
    pub recovered_changes: Vec<crate::start_recovery::RecoveredChange>,
    /// The generation step 8 made current itself at this start (the first
    /// generation, or a factory update), audited as `generation.activated`;
    /// `None` when it activated an existing one.
    pub activated: Option<Activation>,
    /// Step 11 for step 13: LISA's environment, with a gateway token
    /// rotated before each of its starts (`gateway::LisaTokens`).
    pub gateway_start: crate::gateway::GatewayStart,
    /// Step 10: the model gateway and the egress proxy on `[listen]
    /// gateway`, bound by [`boot`] and served by [`Booted::serve`].
    pub model_gateway: crate::gateway::ModelGateway,
    /// T11 §4.2.4's checks before each start of `lisa`: P1, then P2–P4
    /// through [`Booted::drift`] (`drift::KernelPreflight`; tests that have
    /// no LISA installed put their own).
    pub lisa_preflight: Arc<dyn crate::start::LisaPreflight>,
    /// T04-11: LISA's preflight P2–P4 and the drift scan while serving
    /// (T08 §4.9, T11 §4.2.4).
    pub drift: Arc<crate::drift::DriftGuard>,
    /// `[drift] scan_interval_seconds` of the generation in force at the
    /// start (the reload after an activation is T04-11 part 2's).
    pub drift_interval: Duration,
    /// `GET /v2/health`'s `generation` (F06 §3.2, T04-12).
    generation_view: Arc<crate::health_generation::GenerationView>,
    /// The automatic good mark's observer for this run (release item 50):
    /// every start of andromedad starts its window again.
    pub good_mark: Arc<crate::good_mark::GoodMark>,
    /// What each of step 13's spawns hid (T06 §4.14).
    pub hidden_at_spawn: Arc<crate::start::HiddenAtSpawn>,
    /// Step 13's supervisor, once [`Booted::serve`] has run it; `None`
    /// before that, or when step 13 could not build one (no helper), and
    /// `/v2/services` then answers 503 `sandbox_unavailable` (#266). During
    /// an emergency stop it exists, with every service registered `stopped`
    /// (T04-6 part 2).
    pub supervisor: Option<Arc<crate::supervisor::Supervisor>>,
    /// Step 14's scheduler, once [`Booted::serve`] has run it (T04-9);
    /// `None` when step 13 started no supervisor.
    pub scheduler: Option<Arc<crate::scheduler::Scheduler>>,
    /// What an activation reloads and verifies (T04-11), once
    /// [`Booted::serve`] has run steps 13 and 14: T08-7's `Applier` hands
    /// it to `activation::settle`.
    pub parts: Option<Arc<crate::activation::KernelParts>>,
    /// The same parts, for the production applier ([`Booted::set_parts`]):
    /// until set it answers `components_not_ready`.
    pub parts_cell: crate::applier::PartsCell,
    /// `$NOTIFY_SOCKET` as the process found it (`main` sets it): step 14
    /// sends `READY=1` there once (T12's unit is `Type=notify`). `None`:
    /// nothing is sent.
    pub notify_socket: Option<std::ffi::OsString>,
    /// The generation active at this start (step 8).
    pub generation: GenerationId,
    /// The executor service (T06-10, [`crate::executor`]) over step 7's
    /// helper link, opened after step 7 whether or not the helper is
    /// connected: without one every run is 503 `sandbox_unavailable`.
    /// `None` only when it could not open (logged); `/v2/exec` then
    /// answers the same.
    pub exec: Option<Arc<dyn crate::exec::ExecPort>>,
    /// The same service, for the kernel's own runs (T08's package step and
    /// `packages.present`, through `andromeda_harness`'s `ExecRunner`).
    pub executor: Option<Arc<andromeda_executor::ExecService>>,
    /// The watcher that ends executions when a personal mount appears
    /// (`executor::kill_on_new_mounts`, T06 §4.14), with the executor: it
    /// runs as long as the posture's sender does.
    pub mount_watch: Option<tokio::task::JoinHandle<()>>,
    /// Step 7: the posture in force (T07), behind `GET /v2/posture`, and
    /// kept current while serving.
    pub posture: Arc<crate::posture::PostureState>,
    /// Step 7: the link to the privileged helper (its control client, or
    /// none), kept current while serving; the supervisor and the executor
    /// service take the client from it.
    pub helper: crate::posture::HelperLink,
    /// Held until the process exits: the single-instance lock (step 3).
    _lock: File,
}

impl std::fmt::Debug for Booted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Booted")
            .field("home", &self.paths.home())
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// Steps 1–6 and 9. A failure after `daemon.started` is written also
/// writes `daemon.stopping{reason: "startup_failed"}`.
///
/// `logs/startup-failure.json` is written only by a start that holds
/// `kernel/.lock`: a refused account (root, another user) or a second
/// instance never writes to the volume, so it can neither leave files the
/// kernel account cannot replace nor overwrite a running daemon's record.
///
/// # Errors
/// The first failing step.
pub async fn boot(config_path: &Path, env: BootEnv) -> Result<Booted, StartupFailure> {
    boot_with(config_path, env, StartRollback::ask_first()).await
}

/// How safe mode's decision at the start rolls back to `good` when its
/// marker allows it (F07 §4.3 step 2, T04-12).
pub enum StartRollback<'a> {
    /// T08-11's fallback ([`crate::fallback::FallbackToGood`]) over this
    /// volume and audit log, with this gate; [`boot`] gives
    /// [`crate::fallback::AskFirst`].
    Fallback(crate::fallback::Gate),
    /// A rollback of the caller's (tests).
    With(&'a dyn crate::safe_mode::Rollback),
}

impl StartRollback<'_> {
    /// Production's: the fallback that asks a person first
    /// ([`crate::fallback::AskFirst`]).
    #[must_use]
    pub fn ask_first() -> Self {
        Self::Fallback(Arc::new(crate::fallback::AskFirst))
    }
}

/// A caller's rollback as [`StartRollback::With`], so tests that pass one
/// (`boot_with(.., &rollback)`) need no wrapper.
impl<'a, R: crate::safe_mode::Rollback> From<&'a R> for StartRollback<'a> {
    fn from(rollback: &'a R) -> Self {
        Self::With(rollback)
    }
}

/// [`boot`] with the rollback that safe mode's decision at the start may
/// make (F07 §4.3 step 2); tests give their own gate or rollback.
///
/// # Errors
/// As [`boot`].
pub async fn boot_with<'a>(
    config_path: &Path,
    env: BootEnv,
    rollback: impl Into<StartRollback<'a>>,
) -> Result<Booted, StartupFailure> {
    let rollback = rollback.into();
    let LoadedConfig { paths, config, .. } =
        config::load(config_path, env.config_owner, &env.layout)?;
    for setting in config.unused_settings() {
        tracing::warn!(
            config = %config_path.display(),
            setting,
            "this setting has no effect in this version"
        );
    }
    // Step 1 (rest): files are private unless created with explicit modes
    // (T04 §4.2), and no core dumps, so keys and tokens never reach one.
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    no_core_dumps()?;
    // Step 2.
    let resolved = accounts::resolve(&config.accounts, env.accounts)?;
    accounts::check_own_uid(env.uid, &resolved, &config.accounts.kernel)?;
    // Step 3, first part: from here the volume is ours.
    let lock = lock_volume(&paths)?;
    // A second handle on the same open file keeps the lock while the
    // failure is recorded, even after `boot_locked` dropped its own.
    let held = lock.try_clone().map_err(|e| {
        StartupFailure::new(
            Step::StateVolume,
            "kernel_permissions",
            format!("cannot hold {}: {e}", paths.kernel_lock().display()),
            "sudo andromeda rescue fix-perms",
        )
    })?;
    let now = env.now;
    let result = boot_locked(&paths, config, resolved, lock, now, rollback).await;
    if let Err(failure) = &result {
        record_failure(&paths, failure, Utc::now());
        // F07 §4.1: a refusal the generation is not to blame for takes back
        // this start's attempt (a no-op when step 8 never counted it).
        if !crate::start_recovery::counts(failure) {
            crate::start_recovery::forgive(&paths, now);
        }
    }
    drop(held);
    result
}

/// [`boot_with`], unless `stop` resolves first: then `None`, and nothing
/// was served. A start that is asked to stop did not fail, so its attempt
/// is taken back (F07 §4.1): otherwise three restarts in a row, each
/// stopped before the kernel serves, would be a boot loop and could fall
/// back to `good`.
///
/// The start goes on for up to `grace` ([`STOPPED_START_GRACE`]), so its
/// step ends as ever and `daemon.stopping` is written. What takes longer
/// is cut short, as a kill would: the next start recovers from either.
///
/// # Errors
/// As [`boot`], when the start fails before `stop` or within `grace`.
pub async fn boot_unless_stopped<'a>(
    config_path: &Path,
    env: BootEnv,
    rollback: impl Into<StartRollback<'a>>,
    stop: impl std::future::Future<Output = ()>,
    grace: Duration,
) -> Result<Option<Booted>, StartupFailure> {
    let (layout, owner, started_at) = (env.layout.clone(), env.config_owner, env.now);
    let mut start = Box::pin(boot_with(config_path, env, rollback));
    tokio::select! {
        biased;
        started = &mut start => return started.map(Some),
        () = stop => {}
    }
    tracing::info!("asked to stop during the start");
    if let Ok(started) = tokio::time::timeout(grace, &mut start).await {
        let kernel = started?;
        crate::start_recovery::forgive(&kernel.paths, started_at);
        kernel.stop("signal").await;
    } else {
        tracing::warn!(
            "the start did not end within {}s: cut short",
            grace.as_secs()
        );
        drop(start);
        // Only an attempt counted at `started_at` is taken back: none,
        // when the start did not come to step 8.
        if let Ok(loaded) = config::load(config_path, owner, &layout) {
            crate::start_recovery::forgive(&loaded.paths, started_at);
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_lines)] // T04 §4.3's steps, in order
async fn boot_locked(
    paths: &Paths,
    config: DeploymentConfig,
    resolved: ResolvedAccounts,
    lock: File,
    now: DateTime<Utc>,
    rollback: StartRollback<'_>,
) -> Result<Booted, StartupFailure> {
    crate::check::state_volume(
        paths.home(),
        &paths.kernel_dir(),
        Some((&config.accounts.kernel, resolved.kernel)),
    )?;
    // Step 4.
    let volume = volume::ensure_volume(paths, now).map_err(|e| volume_failure(&e))?;
    // Step 5.
    let fresh = matches!(volume, VolumeStatus::Initialized { .. });
    let key = kernel_key(paths, fresh)?;
    // Step 6.
    let storage = open_storage(paths, &config, now).await?;
    let started = Started {
        paths,
        volume: &volume,
        key: &key,
        storage: &storage,
    };
    write_started(&started, now).await?;
    // The rollback to `good` at the start (F07 §4.3 step 2): one port for
    // the boot counter's safe mode and safe mode's decision below (#345's
    // `count`, #336's `FallbackToGood`).
    let fallback;
    let rollback: &dyn crate::safe_mode::Rollback = match rollback {
        StartRollback::With(rollback) => rollback,
        StartRollback::Fallback(gate) => {
            fallback =
                crate::fallback::FallbackToGood::new(paths.clone(), storage.audit.clone(), gate);
            &fallback
        }
    };
    // Step 8 (the active generation), then safe mode's decision at the
    // start, whose rollback to `good` makes a new current generation: so
    // before step 9, and the rules, budgets and models are those of the
    // generation that runs (#311 review minor 1). Then step 9 (its rules)
    // and step 10's secret store with the gateway tokens' hashes.
    let loaded = async {
        // F07 §4.1, in order: an interrupted apply before anything reads
        // the LISA tree or the view; the current generation; the boot
        // counter, whose fallback makes a new current generation.
        let recovered_changes = crate::start_recovery::recover(paths, &storage.audit, now).await?;
        let (active, activated, unrecorded) = activate_generation(paths, now)?;
        if let Some(activated) = &activated {
            record_activation(&storage.audit, activated, false, now).await?;
        }
        // A factory update an earlier start made current but did not
        // record (it ended, or the append was refused, in between): its
        // record from the generation's metadata, once, marked re-derived
        // (#410 review).
        if let Some((activation, created_at)) = &unrecorded
            && !activation_recorded(&storage.audit, activation.generation, *created_at).await
        {
            record_activation(&storage.audit, activation, true, now).await?;
        }
        // A boot loop enters safe mode here; the decision below falls back.
        crate::start_recovery::count(paths, active.generation, &storage.audit, rollback, now)
            .await?;
        let (safe_mode, held, active) = safe_mode_at_start(paths, &storage, active, rollback).await;
        let budgets = generation_budgets(paths, active)?;
        let rules = load_rules(paths, active)?;
        let invalid = |message: String| generation_unusable(active, &message);
        let layer = crate::secrets::ModelLayer {
            overlay: generation_file(paths, active, "models/providers.toml")?,
            routes: generation_file(paths, active, "models/routes.toml")?,
            invalid: &invalid,
        };
        crate::secrets::open(paths, &config, now, &layer).map(
            |(store, models, findings, tokens)| {
                (
                    active,
                    safe_mode,
                    held,
                    rules,
                    budgets,
                    store,
                    (models, findings),
                    tokens,
                    recovered_changes,
                    activated,
                )
            },
        )
    }
    .await;
    let (
        active,
        safe_mode,
        held,
        rules,
        budgets,
        secrets,
        (models, findings),
        tokens,
        recovered_changes,
        activated,
    ) = match loaded {
        Ok(loaded) => loaded,
        Err(failure) => {
            stop(
                &storage.writer,
                &storage.audit,
                "startup_failed",
                Some(&failure),
            )
            .await;
            return Err(failure);
        }
    };
    let generation = active.generation;
    let rules = Arc::new(rules);
    let secrets = Arc::new(secrets);
    let models = Arc::new(models);
    // The stop lasts across restarts (T04 §4.9): `kernel/stopped` sets the flag.
    let stopped = Arc::new(AtomicBool::new(false));
    let emergency = Arc::new(crate::stop::EmergencyStop::load(
        &paths.stopped_file(),
        Arc::clone(&stopped),
        storage.audit.clone(),
    ));
    // Step 10: `[secrets] import_dir`, each imported key audited.
    if let Err(failure) = crate::secrets::import(&config, &secrets, &storage.audit, now).await {
        stop(
            &storage.writer,
            &storage.audit,
            "startup_failed",
            Some(&failure),
        )
        .await;
        return Err(failure);
    }
    // The session service's kernel context, made before step 10: the
    // egress proxy decides with the rules in force there, which a reload
    // replaces (T04-11, #340 review).
    let context = match crate::kernel::BootContext::new(
        Arc::clone(&rules),
        generation,
        Arc::clone(&stopped),
        models.model_routes(),
        now,
    ) {
        Ok(context) => Arc::new(context),
        Err(e) => {
            let failure = sessions_unavailable("the kernel context", &e);
            stop(
                &storage.writer,
                &storage.audit,
                "startup_failed",
                Some(&failure),
            )
            .await;
            return Err(failure);
        }
    };
    // Step 10: the model gateway's listener and pipeline. Step 11 is its
    // part of every start of `lisa` (`gateway::LisaTokens`).
    let gateway = crate::gateway::ModelGateway::start(crate::gateway::StepTen {
        paths,
        config: &config,
        secrets: &secrets,
        models: &models,
        findings,
        tokens,
        budgets,
        context: &context,
        audit: &storage.audit,
        usage: &storage.usage,
        stopped: &stopped,
        harness_uid: resolved.harness,
    })
    .await;
    let model_gateway = match gateway {
        Ok(gateway) => gateway,
        Err(failure) => {
            stop(
                &storage.writer,
                &storage.audit,
                "startup_failed",
                Some(&failure),
            )
            .await;
            return Err(failure);
        }
    };
    // The end of step 10: the session service, whose secret scan is the
    // store step 10 just opened.
    let sessions = SessionsStart {
        paths,
        config: &config,
        storage: &storage,
        key: &key,
        secrets: &secrets,
        kernel_values: &model_gateway.kernel_values,
        context: &context,
        stopped: &stopped,
    };
    let (approvals, context, session_service) =
        stopping_on_failure(&storage, sessions.start(now).await).await?;
    // Step 7: the helper's handshake and the posture (T07), once the
    // context it goes into exists. A helper that cannot be reached is not
    // fatal: the posture says there is no sandbox.
    let (posture, helper) = stopping_on_failure(
        &storage,
        posture_step(paths, &config, &resolved, &context, &storage, now).await,
    )
    .await?;
    catch_up_approvals(&approvals, &session_service, &context, now).await;
    let helper = crate::posture::HelperLink::new(helper);
    // The executor service over the link (T06-10): it serves `/v2/exec`
    // and the kernel's own runs whether or not the helper is connected yet
    // (without one, every run is `sandbox_unavailable`). One that cannot
    // open leaves executions refused, not the kernel down.
    let (exec, mount_watch) = match crate::executor::open(crate::executor::Parts {
        paths,
        config: &config,
        accounts: &resolved,
        context: Arc::clone(&context),
        sessions: session_service.clone(),
        audit: storage.audit.clone(),
        helper: helper.clone(),
        // The table the proxy behind step 10's listener authenticates
        // against (T06 §4.9.3).
        egress: Some(andromeda_executor::EgressConfig {
            credentials: Arc::clone(&model_gateway.egress_credentials),
            listen: model_gateway.addr,
        }),
    })
    .await
    {
        Ok(service) => {
            let service = Arc::new(service);
            // Release item 57: said at start, not first at a failed run.
            let home = crate::executor::tool_home(paths);
            if let Err(reason) = andromeda_executor::tool_home_check(&home, Some(resolved.tool)) {
                tracing::warn!(
                    reason,
                    home = %home.display(),
                    "the tool account's home is unusable: executions and package steps are refused (tool_home_unavailable); GET /v2/health's executor.tool_home says why"
                );
            }
            // Runs as long as the posture does (the daemon's life).
            let watch =
                crate::executor::kill_on_new_mounts(posture.changes(), Arc::clone(&service));
            (Some(service), Some(watch))
        }
        Err(error) => {
            tracing::error!(%error, "the executor service could not open: executions are refused");
            (None, None)
        }
    };
    // T08-7: the change service over `kernel/changes`, judged through the
    // proposer's session (and the posture step 7 just put in force),
    // applying through the kernel's slot.
    // The production applier (T08-7 part 2), answering
    // `components_not_ready` until `serve` has the parts it reloads.
    let applier = crate::change_routes::ApplierSlot::default();
    let parts_cell = crate::applier::PartsCell::default();
    let packages = exec.as_ref().map(|service| {
        Arc::new(crate::packages::ExecPackages::new(
            Arc::clone(service),
            paths.clone(),
            Arc::clone(&context),
            crate::executor::egress_proxy(service),
        ))
    });
    // An interrupted apply's packages, which step 8 could not undo
    // without the executor (#380 review): undone now, or left for the
    // operator, so its journal does not refuse every later apply.
    if let Some(packages) = &packages {
        crate::start_recovery::recover_packages(
            paths,
            &storage.audit,
            Arc::clone(packages) as Arc<dyn andromeda_harness::apply::PackageStep + Send + Sync>,
            now,
        )
        .await;
    }
    applier.set(Arc::new(crate::applier::KernelApplier::new(
        paths.clone(),
        storage.audit.clone(),
        parts_cell.clone(),
        packages,
    )));
    let changes = stopping_on_failure(
        &storage,
        ChangesStart {
            paths,
            storage: &storage,
            approvals: &approvals,
            sessions: &session_service,
            context: &context,
            secrets: &secrets,
            pricing: models.providers().pricing().enabled,
            package_channels: crate::change_routes::PackageChannels {
                privileged_executor: exec.as_ref().is_some_and(|s| s.privileged_executor()),
                egress_proxy: exec
                    .as_ref()
                    .is_some_and(|s| crate::executor::egress_proxy(s)),
            },
            applier: &applier,
            // Step 8's per-change outcomes (#345): what a crash left in
            // `applying` settled; `Unknown` is dropped.
            recovered: recovered_changes
                .iter()
                .filter_map(|r| {
                    crate::change_routes::recovered_of(&r.outcome).map(|o| (r.change, o))
                })
                .collect(),
        }
        .open(now)
        .await,
    )
    .await?;
    // F06 §3.2's `generation` for `GET /v2/health` (T04-12).
    let generation_view = Arc::new(crate::health_generation::GenerationView::new(
        paths.clone(),
        Arc::clone(&context),
    ));
    // T04-11: P2–P4 before each start of `lisa`, and the drift scan.
    let drift = Arc::new(crate::drift::DriftGuard::new(
        paths.clone(),
        storage.audit.clone(),
        Arc::clone(&context),
        config.approvals.call_ttl_seconds,
        // What a revert finds goes to a person as the kernel's own
        // pending change (T08 §4.9, T08-7).
        Arc::new(crate::drift::ChangeProposals {
            changes: changes.clone(),
            audit: storage.audit.clone(),
        }),
    ));
    Ok(Booted {
        paths: paths.clone(),
        config,
        accounts: Arc::new(resolved),
        volume,
        key,
        writer: storage.writer,
        audit: storage.audit,
        usage: storage.usage,
        sessions: storage.sessions,
        index: storage.index,
        recovered: storage.recovered,
        // Admission stays `unsigned_for_development`: no execution path in
        // v0.2 trusts v1 task state (T03 §4.6).
        tasks: TaskService::new(
            storage.tasks,
            PolicyEngine::default(),
            CapabilityAdmission::unsigned_for_development(),
        )
        .with_rules(&rules),
        rules,
        secrets,
        approvals,
        context,
        session_service: Some(session_service),
        origin_check: crate::origin::agent_surface,
        changes,
        applier,
        started_at: now,
        emergency,
        stopped,
        safe_mode,
        held,
        recovered_changes,
        activated,
        gateway_start: crate::gateway::GatewayStart {
            lisa: Arc::clone(&model_gateway.lisa) as Arc<dyn crate::gateway::LisaEnvSource>,
            runs: Arc::clone(&model_gateway.lisa) as Arc<dyn crate::gateway::RunEnvSource>,
        },
        model_gateway,
        lisa_preflight: Arc::new(crate::drift::KernelPreflight {
            installed: Arc::new(crate::start::InstalledLisa),
            home: Arc::clone(&drift),
        }),
        drift_interval: crate::drift::interval(paths),
        drift,
        generation_view,
        good_mark: Arc::default(),
        hidden_at_spawn: Arc::default(),
        supervisor: None,
        scheduler: None,
        parts: None,
        parts_cell,
        notify_socket: None,
        generation,
        exec: exec
            .clone()
            .map(|service| service as Arc<dyn crate::exec::ExecPort>),
        executor: exec,
        mount_watch,
        posture,
        helper,
        _lock: lock,
    })
}

/// A failure after `daemon.started` also writes
/// `daemon.stopping{reason: "startup_failed"}`.
async fn stopping_on_failure<T>(
    storage: &Storage,
    result: Result<T, StartupFailure>,
) -> Result<T, StartupFailure> {
    if let Err(failure) = &result {
        stop(
            &storage.writer,
            &storage.audit,
            "startup_failed",
            Some(failure),
        )
        .await;
    }
    result
}

/// Startup step 7 (T04 §4.3, T07 §4.8): connect to the helper, collect
/// the environment report and determine the posture, record it and put
/// it in the kernel context.
async fn posture_step(
    paths: &Paths,
    config: &DeploymentConfig,
    accounts: &ResolvedAccounts,
    context: &Arc<crate::kernel::BootContext>,
    storage: &Storage,
    now: DateTime<Utc>,
) -> Result<
    (
        Arc<crate::posture::PostureState>,
        Option<andromeda_executor::spawner::client::SpawnerClient>,
    ),
    StartupFailure,
> {
    use andromeda_executor::profile::{self, PathContext, ProfileSet};
    use andromeda_executor::proto::ProfileName;
    let failure = |code: &'static str, message: String| {
        StartupFailure::new(
            Step::Posture,
            code,
            message,
            "see the posture in the audit log and andromeda doctor",
        )
    };
    let deploy = andromeda_env::overrides::DeployPosture::from_config(
        &config.posture.personal_mounts,
        &config.posture.force_kind,
    )
    .map_err(|e| failure("posture_config_invalid", e.to_string()))?;
    let profile = ProfileName::new(profile::DEFAULT_PROFILE)
        .map_err(|e| e.to_string())
        .and_then(|name| {
            ProfileSet::from_texts(
                profile::builtin::FACTORY,
                &PathContext {
                    paths: paths.clone(),
                    tool_uid: accounts.tool,
                },
            )
            .get(&name)
            .map_err(|e| e.message)
        });
    if let Err(why) = &profile {
        tracing::warn!(%why, "the default sandbox profile is unavailable; the posture cannot use the helper's handshake");
    }
    let mut workspace = vec![paths.workspace()];
    workspace.extend(paths.workspace_aliases());
    let mut ours = vec![paths.home().to_path_buf()];
    ours.extend(workspace.iter().cloned());
    let inputs = crate::posture::Inputs {
        deploy,
        harness_toml: paths.harness_view().join("harness.toml"),
        identity: andromeda_env::report::IdentityFinding {
            kernel_uid: Some(accounts.kernel),
            harness_uid: Some(accounts.harness),
            tool_uid: Some(accounts.tool),
        },
        ours,
        workspace,
        host_channel_vsock: config.host_channel.kind == config::HostChannelKind::Vsock,
        // Step 10 ran before this step (`ModelGateway::start` always puts
        // the egress proxy behind its listener), and the executor hands out
        // credentials from it.
        egress_proxy_running: true,
        profile,
        fs: Arc::new(andromeda_env::hostfs::RealFs),
        sys: Arc::new(andromeda_env::hostfs::RealSys),
    };
    let state = Arc::new(crate::posture::PostureState::new(
        inputs,
        Arc::clone(context),
        storage.audit.clone(),
    ));
    let helper = crate::posture::connect_helper(&config.spawner_socket(paths)).await;
    let caps = helper
        .as_ref()
        .and_then(crate::posture::handshake_capabilities);
    state
        .evaluate(andromeda_env::Trigger::Startup, Some(caps), now)
        .await
        .map_err(|e| posture_failure(&e))?;
    Ok((state, helper))
}

/// Step 7's failure: the posture could not be recorded (an audit append
/// refused, a digest that cannot be made, a report that could not be
/// collected), reported as step 7, not step 6 (#313 review).
fn posture_failure(e: &crate::posture::PostureError) -> StartupFailure {
    StartupFailure::new(
        Step::Posture,
        "posture_unrecordable",
        format!("cannot record the posture: {e}"),
        "free space on the state volume and start again; `andromeda doctor` shows the posture",
    )
}

/// What the session service is made of (T04-4 part 2, T03 §4.7.2): the
/// approval broker over `kernel/approvals/`, the kernel context, the
/// issuer with the kernel key, and the secret scan over the T05 store.
struct SessionsStart<'a> {
    paths: &'a Paths,
    config: &'a DeploymentConfig,
    storage: &'a Storage,
    key: &'a KernelKey,
    secrets: &'a Arc<andromeda_gateway::SecretStore>,
    /// `lisa_web_token`, kept outside the store, scanned all the same.
    kernel_values: &'a Arc<crate::gateway::KernelValues>,
    context: &'a Arc<crate::kernel::BootContext>,
    /// The emergency stop's flag, which the approval broker reads itself.
    stopped: &'a Arc<AtomicBool>,
}

/// A part of the session service that cannot be started. Started at the
/// end of step 10, after the secret store its scan reads: a code of its
/// own there, so the failure file and `daemon.stopping` name the step it
/// happened in (#273 review).
fn sessions_unavailable(what: &str, e: &str) -> StartupFailure {
    StartupFailure::new(
        Step::Gateway,
        "sessions_unavailable",
        format!("cannot start {what}: {e}"),
        "run `andromeda rescue status`; free space or fix the permissions of \
         kernel/approvals and kernel/sessions, then start again",
    )
}

impl SessionsStart<'_> {
    async fn start(
        &self,
        now: DateTime<Utc>,
    ) -> Result<
        (
            crate::approvals::ApprovalBroker,
            Arc<crate::kernel::BootContext>,
            SessionService,
        ),
        StartupFailure,
    > {
        use crate::approvals::{ApprovalAudit, ApprovalBroker, BrokerConfig};
        use crate::kernel::{KernelIssuer, StoredSecrets};
        let fail = |what: &str, e: String| sessions_unavailable(what, &e);
        let c = self.config;
        let broker_cfg = BrokerConfig::new(
            self.paths.approvals_dir(),
            usize::try_from(c.limits.max_pending_approvals).unwrap_or(usize::MAX),
        )
        .with_stop_flag(Arc::clone(self.stopped))
        .with_call_ttl_seconds(c.approvals.call_ttl_seconds)
        .and_then(|cfg| cfg.with_change_ttl_seconds(c.approvals.change_ttl_seconds))
        .map_err(|e| fail("the approval broker", e))?;
        let audit: Arc<dyn ApprovalAudit> = Arc::new(self.storage.audit.clone());
        let broker = ApprovalBroker::open(broker_cfg, audit, now)
            .await
            .map_err(|e| fail("the approval broker", e))?;
        let context = Arc::clone(self.context);
        let ports = Ports {
            // With the generation's command tools (T02 §4.5, T02-15).
            issuer: Arc::new(
                KernelIssuer::new(self.key.key.clone()).with_tools(self.paths.clone()),
            ),
            approvals: Arc::new(broker.clone()),
            ctx: Arc::clone(&context) as Arc<dyn andromeda_runtime::sessions::KernelContext>,
            secrets: Arc::new(StoredSecrets {
                store: Arc::clone(self.secrets),
                kernel: Arc::clone(self.kernel_values),
            }),
        };
        let cfg = SessionConfig {
            max_sessions: usize::try_from(c.limits.max_sessions).unwrap_or(usize::MAX),
            call_approval_ttl_seconds: c.sessions.call_approval_ttl_seconds,
            subagent_idle_close_seconds: c.sessions.subagent_idle_close_seconds,
            idle_evict_seconds: c.sessions.idle_evict_seconds,
            retain_closed_days: c.sessions.retain_closed_days,
            retain_closed_max_bytes: c.sessions.retain_closed_max_bytes,
            raw_retain_days: c.usage.raw_retain_days,
            aggregate_retain_days: c.usage.aggregate_retain_days,
        };
        let service = SessionService::start(
            self.storage.sessions.clone(),
            self.storage.writer.clone(),
            self.storage.audit.clone(),
            self.storage.usage.clone(),
            ports,
            cfg,
            self.storage.index.clone(),
            now,
        )
        .await
        .map_err(|e| fail("the session service", e.to_string()))?;
        Ok((broker, context, service))
    }
}

/// Approvals that allowed their call before the kernel stopped, not yet
/// marked used (T03-16), are settled first, so they are neither expired
/// nor cancelled as stale. Then the items that cannot be decided any more
/// (T04-10 part 2b): those past their time, those of sessions closed while
/// the kernel was down, and calls asked under another generation or
/// posture. They could never be used again, so a failure here is logged,
/// not fatal. It runs after step 7: before it the context holds a
/// provisional posture, under which every item would look stale.
async fn catch_up_approvals(
    broker: &crate::approvals::ApprovalBroker,
    service: &SessionService,
    context: &crate::kernel::BootContext,
    now: DateTime<Utc>,
) {
    match service
        .settle_approvals(broker.approved_unused(), now)
        .await
    {
        Ok(0) => {}
        Ok(n) => tracing::info!(count = n, "approvals used before the stop were settled"),
        Err(e) => tracing::warn!(error = %e, "used approvals could not be settled at start"),
    }
    if let Err(e) = broker.expire(now, true).await {
        tracing::warn!(error = %e, "overdue approvals could not be expired at start");
    }
    let snap = andromeda_runtime::sessions::KernelContext::snapshot(context);
    if let Err(e) = broker
        .cancel_stale(
            |id| service.is_open(id),
            snap.generation,
            &snap.posture_digest,
            now,
        )
        .await
    {
        tracing::warn!(error = %e, "stale approvals could not be cancelled at start");
    }
}

/// The tasks that keep something current while the kernel serves and end
/// with the stop signal: the automatic good mark, the posture's upkeep and
/// the changes'.
#[derive(Default)]
struct Background(Vec<(&'static str, tokio::task::JoinHandle<()>)>);

impl Background {
    fn add(&mut self, name: &'static str, task: tokio::task::JoinHandle<()>) {
        self.0.push((name, task));
    }

    /// Waits for every task, all within `limit`: one still at work then
    /// (a disk or a helper that does not answer) is cut short, or the
    /// shutdown would outlast init's patience before a service was asked to
    /// stop and `daemon.stopping` written.
    ///
    /// A task that panicked is said: it stopped what it kept current
    /// without a word (#313 review, #347 review).
    async fn finish(self, limit: Duration) {
        let deadline = tokio::time::Instant::now() + limit;
        for (name, mut task) in self.0 {
            match tokio::time::timeout_at(deadline, &mut task).await {
                Ok(Err(error)) if error.is_panic() => {
                    tracing::error!("{name} panicked: it was not kept up since");
                }
                Ok(_) => {}
                Err(_) => {
                    tracing::warn!("{name} did not end in time: cut short");
                    task.abort();
                }
            }
        }
    }
}

/// What the change service is made of (T08-7 part 2a): `kernel/changes`,
/// the approval broker, the audit log, T02 through the session service and
/// the kernel context, the kernel's applier slot; and T08-6's checks.
struct ChangesStart<'a> {
    paths: &'a Paths,
    storage: &'a Storage,
    approvals: &'a crate::approvals::ApprovalBroker,
    sessions: &'a SessionService,
    context: &'a Arc<crate::kernel::BootContext>,
    secrets: &'a Arc<andromeda_gateway::SecretStore>,
    pricing: bool,
    /// What V11 says about package managers: the same facts the package
    /// step reads (#380 review).
    package_channels: crate::change_routes::PackageChannels,
    applier: &'a crate::change_routes::ApplierSlot,
    /// Step 8's per-change outcomes (#345), settled before the first sync.
    recovered: Vec<(andromeda_core::ChangeId, crate::changes::Recovered)>,
}

impl ChangesStart<'_> {
    /// Open the records (one that cannot be read refuses the start: a
    /// change must not disappear), settle what step 8's recovery found for
    /// changes a crash left being applied, then follow the broker once,
    /// which also rejects what an interrupted submit left.
    async fn open(
        self,
        now: DateTime<Utc>,
    ) -> Result<crate::change_routes::ChangesState, StartupFailure> {
        use andromeda_harness::store::GenerationStore;
        use andromeda_harness::view::Layout;

        use crate::change_routes::{ChangesState, KernelChecks, KernelJudge};
        let fail = |e: String| {
            StartupFailure::new(
                Step::Gateway,
                "sessions_unavailable",
                format!("cannot start the change service: {e}"),
                "run `andromeda rescue status`; free space or fix the permissions of \
                 kernel/changes, then start again",
            )
        };
        let audit: Arc<dyn crate::approvals::ApprovalAudit> = Arc::new(self.storage.audit.clone());
        let store = GenerationStore::open(&self.paths.generations_dir())
            .map_err(|e| fail(e.to_string()))?;
        let service = crate::changes::ChangeService::open(
            self.paths.changes_dir(),
            self.approvals.clone(),
            audit,
            Arc::new(KernelJudge {
                sessions: self.sessions.clone(),
                context: Arc::clone(self.context),
                store: store.clone(),
                layout: Layout::of(self.paths),
            }),
            Arc::new(self.applier.clone()),
        )
        .map_err(fail)?
        .with_sessions({
            let sessions = self.sessions.clone();
            move |session| sessions.is_open(session)
        });
        crate::change_routes::settle_recovered(&service, self.recovered, now).await;
        // Then what the store says of every change still being applied
        // (#345's `start_recovery::outcome_of`): it still knows after a
        // crash that came once step 8 had acknowledged the journals.
        crate::change_routes::settle_stuck(
            &service,
            |id| crate::change_routes::stuck_outcome(&store, id),
            now,
        )
        .await;
        if let Err(e) = service.sync(now).await {
            tracing::warn!(error = %e, "changes could not follow the approval broker at start");
        }
        // From here a decision, a cancel, an expiry or a closed session
        // moves its change before the broker answers (#409 review), not at
        // the next periodic follow.
        let follower: Arc<dyn crate::approvals::ChangeFollower> = Arc::new(service.clone());
        self.approvals.follow_changes(Arc::downgrade(&follower));
        let checks = KernelChecks::of(
            self.paths,
            Arc::clone(self.secrets),
            self.pricing,
            self.package_channels,
        )
        .map_err(fail)?;
        Ok(ChangesState {
            service,
            sessions: self.sessions.clone(),
            store,
            layout: Layout::of(self.paths),
            checks: Arc::new(checks),
            staging: Arc::default(),
            activations: crate::activation_tasks::Activations::default(),
            _follower: follower,
        })
    }
}

/// The `/v2/approvals` routes (F04 §5).
/// The T08-7 `/v2/changes` rows, by method and path (split out of
/// `Booted::routes` as `approvals_route` is, to keep that one readable).
fn change_route(
    method: Option<axum::http::Method>,
    path: &str,
    state: &crate::change_routes::ChangesState,
) -> Option<MethodRouter> {
    use crate::change_routes::{apply, get_one, list, preview_one, submit, withdraw};
    use axum::http::Method;
    use axum::routing::post;
    Some(match (method, path) {
        (Some(m), "/v2/changes") if m == Method::POST => post(submit).with_state(state.clone()),
        (Some(m), "/v2/changes") if m == Method::GET => get(list).with_state(state.clone()),
        (_, "/v2/changes/{id}") => get(get_one).with_state(state.clone()),
        (_, "/v2/changes/{id}/preview") => post(preview_one).with_state(state.clone()),
        (_, "/v2/changes/{id}/withdraw") => post(withdraw).with_state(state.clone()),
        (_, "/v2/changes/{id}/apply") => post(apply).with_state(state.clone()),
        _ => return None,
    })
}

/// The `/v2/generations` rows (T08 §4.10–§4.11, release item 41): the
/// reads, rollback, pin, unpin and mark-good, split out of
/// `Booted::routes` as `approvals_route` is.
fn generations_route(
    path: &str,
    state: &crate::generations_api::GenerationsState,
) -> Option<MethodRouter> {
    use crate::generations_api::{diff, list, mark_good, pin, rollback, show, unpin};
    use axum::routing::post;
    Some(match path {
        "/v2/generations" => get(list).with_state(state.clone()),
        "/v2/generations/{n}" => get(show).with_state(state.clone()),
        "/v2/generations/{a}/diff/{b}" => get(diff).with_state(state.clone()),
        "/v2/generations/rollback" => post(rollback).with_state(state.clone()),
        "/v2/generations/{n}/pin" => post(pin).with_state(state.clone()),
        "/v2/generations/{n}/unpin" => post(unpin).with_state(state.clone()),
        "/v2/generations/{n}/mark-good" => post(mark_good).with_state(state.clone()),
        _ => return None,
    })
}

/// The T05-12/13 `/v2/models/*` rows (T05 §4.11), split out of
/// `Booted::routes` as `approvals_route` is.
fn models_route(path: &str, state: &crate::models_api::ModelsState) -> Option<MethodRouter> {
    use crate::models_api::{probe, providers, routes};
    Some(match path {
        "/v2/models/providers" => get(providers).with_state(state.clone()),
        "/v2/models/routes" => get(routes).with_state(state.clone()),
        "/v2/models/probe" => axum::routing::post(probe).with_state(state.clone()),
        _ => return None,
    })
}

fn approvals_route(
    path: &str,
    state: &crate::approvals_api::ApprovalsState,
) -> Option<MethodRouter> {
    use crate::approvals_api::{cancel, decide, list};
    Some(match path {
        "/v2/approvals" => get(list).with_state(state.clone()),
        "/v2/approvals/{id}" => get(crate::approvals_api::get).with_state(state.clone()),
        "/v2/approvals/{id}/decide" => axum::routing::post(decide).with_state(state.clone()),
        "/v2/approvals/{id}/cancel" => axum::routing::post(cancel).with_state(state.clone()),
        _ => return None,
    })
}

/// The session rows T03 §4.8 specifies (release item 42): the six of PR
/// A, and `POST /v2/sessions/claim` and `GET /v2/sessions` (the list) of PR
/// B.
fn sessions_route(
    method: Option<&axum::http::Method>,
    path: &str,
    state: &crate::session_routes::SessionsState,
) -> Option<MethodRouter> {
    use crate::session_routes::{authorize, claim, close, create, list, outcomes, taint};
    use axum::routing::post;
    let post_row = method == Some(&axum::http::Method::POST);
    Some(match path {
        "/v2/sessions" if post_row => post(create).with_state(state.clone()),
        "/v2/sessions" => get(list).with_state(state.clone()),
        "/v2/sessions/claim" => post(claim).with_state(state.clone()),
        "/v2/sessions/{id}" => get(crate::session_routes::get).with_state(state.clone()),
        "/v2/sessions/{id}/authorize" => post(authorize).with_state(state.clone()),
        "/v2/sessions/{id}/outcomes" => post(outcomes).with_state(state.clone()),
        "/v2/sessions/{id}/taint" => post(taint).with_state(state.clone()),
        "/v2/sessions/{id}/close" => post(close).with_state(state.clone()),
        _ => return None,
    })
}

/// Best effort: `logs/startup-failure.json` (F07 §3.5).
fn record_failure(paths: &Paths, failure: &StartupFailure, at: DateTime<Utc>) {
    let body = json!({
        "v": 1,
        "at": at,
        "step": failure.step.number(),
        "code": failure.code,
        "exit_code": failure.exit_code,
        "andromedad_version": env!("CARGO_PKG_VERSION"),
        "message": failure.message,
        "fix": failure.fix,
    });
    let dir = paths.logs_dir();
    if create_dir(&dir, LOGS_MODE).is_ok() {
        let _ = write_private(
            &dir.join("startup-failure.json"),
            body.to_string().as_bytes(),
        );
    }
}

/// Set the process non-dumpable (Linux) and its core size limit to zero.
fn no_core_dumps() -> Result<(), StartupFailure> {
    let fail = |what: &str, e: std::io::Error| {
        StartupFailure::new(
            Step::Config,
            "core_dumps_on",
            format!("cannot {what}: {e}"),
            "start andromedad without seccomp or rlimit restrictions on prctl and setrlimit",
        )
    };
    rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|e| fail("set the core size limit to 0", e.into()))?;
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| fail("mark the process non-dumpable", e.into()))?;
    Ok(())
}

/// `logs/`: 0750 (00 §3.3; the image gives it the operators group).
const LOGS_MODE: u32 = 0o750;

/// The runtime directory holds the 0666 sockets: 0755.
const RUNTIME_MODE: u32 = 0o755;

/// Create a directory with exactly `mode` (the umask is 0077); an existing
/// one is left as it is.
fn create_dir(path: &Path, mode: u32) -> std::io::Result<()> {
    match fs::DirBuilder::new().mode(mode).create(path) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(mode)),
    }
}

/// Step 3: create the volume root (0755) and `kernel/` (0700) on first
/// start, then take `kernel/.lock` exclusively and write this pid into it.
fn lock_volume(paths: &Paths) -> Result<File, StartupFailure> {
    let fail = |path: &Path, e: &std::io::Error| {
        StartupFailure::new(
            Step::StateVolume,
            "kernel_permissions",
            format!("cannot prepare {}: {e}", path.display()),
            "sudo andromeda rescue fix-perms",
        )
    };
    let home = paths.home();
    let kernel = paths.kernel_dir();
    create_dir(home, 0o755).map_err(|e| fail(home, &e))?;
    create_dir(&kernel, 0o700).map_err(|e| fail(&kernel, &e))?;
    let path = paths.kernel_lock();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(&path)
        .map_err(|e| fail(&path, &e))?;
    // fs4's `flock`, not `File::try_lock`: the MSRV is below 1.89.
    match fs4::FileExt::try_lock(&file) {
        Ok(()) => {}
        Err(fs4::TryLockError::WouldBlock) => {
            let mut holder = String::new();
            let _ = file.read_to_string(&mut holder);
            let pid = holder.trim();
            let who = if pid.is_empty() {
                String::new()
            } else {
                format!(" (pid {pid})")
            };
            return Err(StartupFailure::new(
                Step::StateVolume,
                "instance_running",
                format!("another process holds {}{who}", path.display()),
                "stop it; `rescue` cannot use direct mode either while it runs",
            ));
        }
        Err(fs4::TryLockError::Error(e)) => return Err(fail(&path, &e)),
    }
    file.set_len(0)
        .and_then(|()| file.write_all(format!("{}\n", std::process::id()).as_bytes()))
        .and_then(|()| file.sync_all())
        .map_err(|e| fail(&path, &e))?;
    Ok(file)
}

fn volume_failure(e: &MigrationError) -> StartupFailure {
    let code = e.code();
    let fix = match code {
        "volume_too_new" => "start a newer image, or follow runbook D",
        "import_pending" => {
            "run `sudo andromeda state import --resume` (andromedad stopped) to finish or roll back the import"
        }
        "insufficient_space" => "free space on the state volume and start again",
        "migration_failed" => {
            "report the defect; if the commit had begun, start this release again or undo it with `rescue restore-backup`"
        }
        _ => "run `andromeda rescue status` and decide by hand",
    };
    StartupFailure::new(Step::VolumeVersion, code, e.to_string(), fix)
}

/// Write a private file atomically: a 0600 temporary file, synced, renamed
/// over the target, then the directory synced.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// 32 bytes from the workspace's CSPRNG (`uuid`'s v4 generator, 122 random
/// bits each), condensed with SHA-256.
pub(crate) fn random_seed() -> [u8; 32] {
    let mut hasher = Sha256::new();
    for _ in 0..4 {
        hasher.update(uuid::Uuid::new_v4().as_bytes());
    }
    hasher.finalize().into()
}

/// Step 5: load the kernel's signing key, or generate it on first start.
/// The file is 64 lowercase hex characters and a newline, mode 0600.
///
/// It is generated only when the volume was just initialized or `keys/`
/// does not exist at all (a factory reset or a state import, which never
/// carry keys, F07 §4.4). A key missing from an existing `keys/` on a used
/// volume is a loss, not a first start: the start is refused instead of
/// silently invalidating every envelope.
fn kernel_key(paths: &Paths, fresh: bool) -> Result<KernelKey, StartupFailure> {
    let dir = paths.keys_dir();
    let path = dir.join(SIGNING_KEY_FILE);
    let invalid = |message: String| {
        StartupFailure::new(
            Step::SigningKey,
            "signing_key_invalid",
            message,
            "restore kernel/keys/ from a backup, or `rescue factory-reset --level all` to start over",
        )
    };
    let io = |p: &Path, e: &std::io::Error| invalid(format!("cannot use {}: {e}", p.display()));
    remove_key_leftovers(&paths.kernel_dir()).map_err(|e| io(&paths.kernel_dir(), &e))?;
    let keys_existed = match fs::symlink_metadata(&dir) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(io(&dir, &e)),
    };
    if !keys_existed {
        // `keys/` appears only with its key in it: the key is written into
        // a temporary directory that is renamed into place, so a start
        // interrupted in between leaves no `keys/` without a key (which a
        // later start would have to refuse as a lost key).
        let seed = random_seed();
        let tmp = paths
            .kernel_dir()
            .join(format!("{KEYS_TMP_PREFIX}{}.tmp", uuid::Uuid::new_v4()));
        let made = create_dir(&tmp, 0o700)
            .and_then(|()| {
                write_private(
                    &tmp.join(SIGNING_KEY_FILE),
                    format!("{}\n", encode_hex(&seed)).as_bytes(),
                )
            })
            .and_then(|()| fs::rename(&tmp, &dir))
            .and_then(|()| File::open(paths.kernel_dir())?.sync_all());
        if let Err(e) = made {
            let _ = fs::remove_dir_all(&tmp);
            return Err(io(&dir, &e));
        }
        let key = SigningKey::from_bytes(&seed);
        let id = key_id(&key.verifying_key());
        return Ok(KernelKey {
            key,
            id,
            generated: true,
        });
    }
    let (seed, generated) = match fs::read_to_string(&path) {
        Ok(text) => {
            let hex = text.strip_suffix('\n').unwrap_or(&text);
            let seed = decode_seed(hex).ok_or_else(|| {
                invalid(format!(
                    "{} is not a 32-byte seed in lowercase hex",
                    path.display()
                ))
            })?;
            (seed, false)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && fresh => {
            let seed = random_seed();
            let text = format!("{}\n", encode_hex(&seed));
            write_private(&path, text.as_bytes()).map_err(|e| io(&path, &e))?;
            (seed, true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(invalid(format!(
                "{} is missing on a volume that is already in use; refusing to replace the \
                 kernel's key, which would invalidate every envelope",
                path.display()
            )));
        }
        Err(e) => return Err(io(&path, &e)),
    };
    let key = SigningKey::from_bytes(&seed);
    let id = key_id(&key.verifying_key());
    Ok(KernelKey { key, id, generated })
}

/// The prefix of the temporary directory a new `keys/` is built in.
const KEYS_TMP_PREFIX: &str = ".keys.";

/// Remove temporary key directories an interrupted start left in `kernel/`.
fn remove_key_leftovers(kernel: &Path) -> std::io::Result<()> {
    for entry in fs::read_dir(kernel)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(KEYS_TMP_PREFIX) && name.ends_with(".tmp") {
            fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}

/// Create `path` and every missing parent with exactly `mode` (the umask
/// is 0077, which would make missing parents 0700).
pub(crate) fn create_dirs(path: &Path, mode: u32) -> std::io::Result<()> {
    let missing: Vec<&Path> = path.ancestors().take_while(|p| !p.exists()).collect();
    for dir in missing.into_iter().rev() {
        create_dir(dir, mode)?;
    }
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn decode_seed(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(seed)
}

struct Storage {
    writer: Writer,
    audit: AuditLog,
    usage: UsageStore,
    sessions: SessionDirs,
    index: Vec<IndexEntry>,
    recovered: Recovered,
    tasks: FileTaskStore,
}

fn audit_settings(config: &DeploymentConfig) -> AuditSettings {
    let a = &config.audit;
    AuditSettings {
        segment_max_bytes: a.segment_max_bytes,
        segment_max_age: Duration::from_secs(u64::from(a.segment_max_age_hours) * 3600),
        head_every_records: a.head_every_records,
        retain_days: a.retain_days,
        retain_max_bytes: a.retain_max_bytes,
        on_broken_chain: match a.on_broken_chain {
            config::OnBrokenChain::Refuse => OnBrokenChain::Refuse,
            config::OnBrokenChain::Quarantine => OnBrokenChain::Quarantine,
        },
        query_scan_max_records: a.query_scan_max_records,
    }
}

fn storage_failure(what: &str, e: &dyn std::fmt::Display) -> StartupFailure {
    StartupFailure::new(
        Step::Audit,
        "storage_unreadable",
        format!("cannot open {what}: {e}"),
        "run `andromeda rescue status`; free space or fix permissions, then start again",
    )
}

pub(crate) fn audit_failure(e: &AuditError) -> StartupFailure {
    match e {
        AuditError::ChainBroken { .. } => StartupFailure::new(
            Step::Audit,
            "audit_chain_broken",
            format!("audit {e}"),
            "`sudo andromeda rescue audit-verify` to locate it; quarantine follows T03 §4.4.3 \
             ([audit] on_broken_chain = \"quarantine\")",
        ),
        _ => StartupFailure::new(
            Step::Audit,
            "audit_unwritable",
            format!("cannot open the audit log: {e}"),
            "free space on the state volume and start again",
        ),
    }
}

const fn dropped(recovery: &Recovery) -> u64 {
    match recovery {
        Recovery::Clean => 0,
        Recovery::TornTail { dropped_bytes, .. } => *dropped_bytes,
    }
}

/// Step 6 (T03 §4.9.1): audit, ledger and session logs are verified and
/// repaired before the writer takes them; orphaned reservations are
/// settled; a finished migration is audited.
async fn open_storage(
    paths: &Paths,
    config: &DeploymentConfig,
    now: DateTime<Utc>,
) -> Result<Storage, StartupFailure> {
    let settings = audit_settings(config);
    let audit_dir = paths.audit_dir();
    let opened = open_audit(&audit_dir, &settings, now).map_err(|e| audit_failure(&e))?;
    let audit_tail = opened.log.head().seq;
    let ledger_dir = paths.usage_dir().join("ledger");
    let opened_ledger =
        open_ledger(&ledger_dir, now).map_err(|e| storage_failure("the usage ledger", &e))?;
    let ledger_truncated_bytes = dropped(&opened_ledger.recovery);
    let (ledger_log, ledger) = opened_ledger.into_parts();
    let sessions = SessionDirs::new(paths);
    let (index, report) = sessions
        .recover(audit_tail)
        .map_err(|e| storage_failure("the session logs", &e))?;
    let tasks = FileTaskStore::open(paths.tasks_dir())
        .map_err(|e| storage_failure("the v0.1 task store", &e))?;
    let storage = &config.storage;
    let mut wcfg = WriterConfig::new(paths.home().to_owned());
    wcfg.queue = usize::try_from(storage.writer_queue).unwrap_or(usize::MAX);
    wcfg.max_delay = Duration::from_millis(storage.group_commit_max_delay_ms);
    wcfg.max_records = usize::try_from(storage.group_commit_max_records).unwrap_or(usize::MAX);
    let writer = Writer::start(
        wcfg,
        vec![
            (LogId::new(AUDIT_LOG), opened.log),
            (LogId::new(LEDGER_LOG), ledger_log),
        ],
    )
    .map_err(|e| storage_failure("the storage writer", &e))?;
    let audit = AuditLog::new(
        writer.clone(),
        &audit_dir,
        settings,
        opened.active_first_seq,
        opened.active_opened_at,
    );
    let usage = UsageStore::new(writer.clone(), &ledger_dir, ledger);
    let ledger_reserves_settled = usage.recover(now).await.map_err(|e| {
        storage_failure(
            "the usage ledger (settling the last run's reservations)",
            &e,
        )
    })?;
    if let Some(journal) =
        volume::pending_audit(paths).map_err(|e| storage_failure("the migration journal", &e))?
    {
        let mut event = AuditEvent::new("volume.migrated", Principal::Kernel, "volume migrated");
        event.data = journal.audit_data();
        audit
            .append(event, Durability::Sync, now)
            .await
            .map_err(|e| audit_failure(&e))?;
        volume::clear_pending_audit(paths)
            .map_err(|e| storage_failure("the migration journal", &e))?;
    }
    Ok(Storage {
        writer,
        audit,
        usage,
        sessions,
        index,
        recovered: Recovered {
            audit_truncated_bytes: dropped(&opened.recovery),
            audit_chain: opened.status,
            ledger_truncated_bytes,
            ledger_reserves_settled,
            sessions: report,
        },
        tasks,
    })
}

struct Started<'a> {
    paths: &'a Paths,
    volume: &'a VolumeStatus,
    key: &'a KernelKey,
    storage: &'a Storage,
}

fn volume_data(volume: &VolumeStatus) -> Value {
    match volume {
        VolumeStatus::Initialized { version } => {
            json!({"status": "initialized", "version": version})
        }
        VolumeStatus::Current { version } => json!({"status": "current", "version": version}),
        VolumeStatus::Migrated { from, to, .. } => {
            json!({"status": "migrated", "from": from, "to": to})
        }
    }
}

fn chain_data(chain: &ChainStatus) -> Value {
    match chain {
        ChainStatus::Intact => json!({"status": "intact"}),
        ChainStatus::Quarantined {
            first_bad_seq,
            last_good_seq,
            this_start,
            ..
        } => json!({"status": "quarantined", "first_bad_seq": first_bad_seq,
                    "last_good_seq": last_good_seq, "this_start": this_start}),
    }
}

async fn write_started(s: &Started<'_>, now: DateTime<Utc>) -> Result<(), StartupFailure> {
    let r = &s.storage.recovered;
    let mut event = AuditEvent::new("daemon.started", Principal::Kernel, "andromedad started");
    event.data = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
        "home": s.paths.home(),
        "volume": volume_data(s.volume),
        "signing_key": {"id": s.key.id, "generated": s.key.generated},
        "audit_chain": chain_data(&r.audit_chain),
        "recovered": {
            "audit_truncated_bytes": r.audit_truncated_bytes,
            "ledger_truncated_bytes": r.ledger_truncated_bytes,
            "ledger_reserves_settled": r.ledger_reserves_settled,
            "sessions_recovered": r.sessions.sessions_recovered,
            "sessions_corrupt": r.sessions.sessions_corrupt,
            "session_records_dropped": r.sessions.session_records_dropped,
            "sessions_moved_to_closed": r.sessions.moved_to_closed,
            "session_ghosts": r.sessions.ghosts,
        },
        "pending_steps": PENDING_STEPS,
    });
    s.storage
        .audit
        .append(event, Durability::Sync, now)
        .await
        .map(|_| ())
        .map_err(|e| audit_failure(&e))
}

/// What step 8 activated: the current generation, and the good one as the
/// store had it then (`None` when there is none or it cannot be read).
#[derive(Debug, Clone, Copy)]
struct Active {
    generation: GenerationId,
    good: Option<GenerationId>,
}

/// Safe mode at the start (T04-12, F07 §4.3), after step 8 and before
/// step 9: a marker found now holds its services at step 13, unless the
/// rollback to `good` it allows is made, and then the generation steps
/// 9–14 run is the new current one (returned). A marker that cannot be
/// handled holds every critical service; without the store's facts no
/// rollback is decided.
async fn safe_mode_at_start(
    paths: &Paths,
    storage: &Storage,
    active: Active,
    rollback: &dyn crate::safe_mode::Rollback,
) -> (
    crate::safe_mode::SafeMode,
    crate::safe_mode::AtStart,
    Active,
) {
    use andromeda_harness::store::GenerationStore;

    use crate::safe_mode::{AtStart, Generations, NoRollback, SafeMode};
    let safe_mode = SafeMode::load(
        paths.safe_mode_file(),
        Arc::new(storage.audit.clone()) as Arc<dyn crate::supervisor::ServiceAudit>,
    );
    let store = GenerationStore::open(&paths.generations_dir()).ok();
    let generations = store.as_ref().and_then(|s| Generations::read(s).ok());
    let decided = if let Some(generations) = generations {
        safe_mode.at_start(generations, rollback).await
    } else {
        let generations = Generations {
            current: active.generation,
            good: active.good,
            rolled_back_to: None,
        };
        safe_mode.at_start(generations, &NoRollback).await
    };
    let held = decided.unwrap_or_else(|e| {
        tracing::error!(error = %e, "safe mode at start: holding every critical service");
        AtStart::Held(None)
    });
    let now_active = store
        .and_then(|s| s.pointers().ok())
        .and_then(|p| {
            Some(Active {
                generation: p.current?,
                good: p.good,
            })
        })
        .unwrap_or(active);
    (safe_mode, held, now_active)
}

/// The operator's fix when the current generation is unusable. This build
/// never falls back to `good` by itself (T04 §4.3 status), so while a
/// different good generation may still work the fix is to roll back to it,
/// never a reset or a restore (#274 review); the rollback works on a
/// damaged current too (T08 §4.10, tested in `tests/step8.rs`).
/// `otherwise` when there is no such one.
fn unusable_generation_fix(
    current: Option<GenerationId>,
    good: Option<GenerationId>,
    otherwise: &str,
) -> String {
    match (current, good) {
        (Some(current), Some(good)) if current != good => format!(
            "generation {good} (good) was not tried, this build does not fall back: roll back \
             to it with `sudo andromeda rescue rollback --last-good`, then start again"
        ),
        _ => otherwise.to_owned(),
    }
}

/// Step 8 (T08 §4.4, T08-3/T08-4): the generation store, written with
/// generation 1 on the first start, and the `harness` link pointing at the
/// materialized current generation of this image's factory layer. A
/// failure refuses the start: the harness never runs on whatever the old
/// directory holds. No fallback to `good` yet (T04 §4.3 status).
#[allow(clippy::type_complexity)]
fn activate_generation(
    paths: &Paths,
    now: DateTime<Utc>,
) -> Result<
    (
        Active,
        Option<Activation>,
        Option<(Activation, DateTime<Utc>)>,
    ),
    StartupFailure,
> {
    use andromeda_harness::store::GenerationStore;
    use andromeda_harness::view::{Layout, ensure_active, factory_update_of};
    const CHECK: &str = "check generations/ and harness.d/ on the state volume (T08 §4.4)";
    let fail = |message: String, fix: String| {
        StartupFailure::new(Step::Generation, "no_usable_generation", message, fix)
    };
    let store = GenerationStore::open(&paths.generations_dir()).map_err(|e| {
        fail(
            format!("{}: {e}", paths.generations_dir().display()),
            CHECK.into(),
        )
    })?;
    let first = store.pointers().ok().and_then(|p| p.current).is_none();
    let started = ensure_active(&store, &Layout::of(paths), now).map_err(|e| {
        let pointers = store.pointers().ok();
        let current = pointers.as_ref().and_then(|p| p.current);
        let good = pointers.as_ref().and_then(|p| p.good);
        let message = match current {
            Some(current) => format!("generation {current} (current) cannot be activated: {e}"),
            None => e.to_string(),
        };
        let otherwise = format!(
            "{CHECK}; if the generation itself is damaged, \
             `sudo andromeda rescue factory-reset --level harness` or `restore-backup`"
        );
        fail(message, unusable_generation_fix(current, good, &otherwise))
    })?;
    // A new factory layer (T08-14). An unverified update is verified once
    // the kernel serves (`activation::verify_at_start`); until it has a
    // result, it and a dropped overlay are logged on every start
    // (`Started` derives both from the store each time).
    if let Some(reason) = &started.overlay_dropped {
        tracing::warn!(
            generation = %started.current,
            %reason,
            "the new factory layer could not carry the overlay: it was dropped; roll back to keep it"
        );
    }
    if started.unverified_update {
        tracing::warn!(
            generation = %started.current,
            "the current generation is a factory update without a verification result: it is verified once the kernel serves (T08-9)"
        );
    }
    // Release item 30: overlay files the new factory layer also changed
    // keep the overlay's content (T08 §4.1); said here, in the audit
    // record and on the activation, never only in the generation's meta.
    if let Some(update) = started
        .factory_update
        .as_ref()
        .filter(|u| u.overlay_dropped.is_none() && !u.conflicts.is_empty())
    {
        tracing::warn!(
            generation = %update.generation,
            conflicts = update.conflicts.len(),
            "the overlay keeps its own content in files the new factory layer also changed"
        );
    }
    let good = store.pointers().ok().and_then(|p| p.good);
    let of_update = |update: &andromeda_harness::view::FactoryUpdate| Activation {
        generation: update.generation,
        previous: store.meta(update.generation).ok().and_then(|m| m.parent),
        source: "factory_update",
        overlay_dropped: update.overlay_dropped.clone(),
        // Entries the overlay kept over a changed factory file: none
        // when it was dropped (`overlay_dropped` says that case).
        conflicts: if update.overlay_dropped.is_some() {
            Vec::new()
        } else {
            update.conflicts.clone()
        },
        conflicts_exact: update.conflicts_exact,
    };
    let activated = if first {
        Some(Activation {
            generation: started.current,
            previous: None,
            source: "factory",
            overlay_dropped: None,
            conflicts: Vec::new(),
            conflicts_exact: true,
        })
    } else {
        started.factory_update.as_ref().map(of_update)
    };
    // The current generation is a factory update made at an earlier start:
    // its record is checked for (and re-derived if missing) by the caller.
    // Metadata that cannot be read gives no record, as before.
    let unrecorded = if activated.is_none() {
        factory_update_of(&store, started.current)
            .ok()
            .flatten()
            .and_then(|update| {
                let created_at = store.meta(update.generation).ok()?.created_at;
                Some((of_update(&update), created_at))
            })
    } else {
        None
    };
    Ok((
        Active {
            generation: started.current,
            good,
        },
        activated,
        unrecorded,
    ))
}

/// Whether the audit log holds `generation.activated` for `generation`
/// (made current at `created_at`), as far as it can tell (#410 review N1):
/// - one query, newest first, by kind and generation finds such a record
///   wherever it is, so a clock stepped back since the update does not
///   matter;
/// - missing counts only when that query read the whole log (within its
///   bound, `[audit] query_scan_max_records`) and the log still reaches
///   back to `created_at` (its oldest record is no later);
/// - a log pruned past the update (retention, quarantine), a scan that
///   stopped at its bound, or a query that failed is "cannot tell"
///   (logged): never a reason to write the record again, so it is written
///   at most once. A failed query does not fail the start either (no new
///   startup code): not writing can never write a duplicate.
///
/// The cost at each start while a factory update is current: that bounded
/// scan from the newest end, and one record read from the oldest.
async fn activation_recorded(
    audit: &AuditLog,
    generation: GenerationId,
    created_at: DateTime<Utc>,
) -> bool {
    use andromeda_runtime::AuditQuery;
    let unknown = |why: String| {
        tracing::warn!(
            %generation, %why,
            "generation.activated: cannot tell whether it is recorded, so it is not written again"
        );
        true
    };
    let found = match audit
        .query(&AuditQuery {
            before_seq: Some(u64::MAX),
            kinds: vec!["generation.activated".into()],
            generation: Some(generation),
            limit: 1,
            ..AuditQuery::default()
        })
        .await
    {
        Ok(found) => found,
        Err(e) => return unknown(format!("the audit log could not be read: {e}")),
    };
    if !found.records.is_empty() {
        return true;
    }
    if found.scan_limit_hit {
        return unknown("more records since than one query scans".into());
    }
    let oldest = match audit
        .query(&AuditQuery {
            after_seq: 0,
            limit: 1,
            ..AuditQuery::default()
        })
        .await
    {
        Ok(oldest) => oldest,
        Err(e) => return unknown(format!("the audit log could not be read: {e}")),
    };
    match oldest.records.first() {
        Some(record) if record.ts <= created_at => false,
        _ => unknown("the audit log no longer reaches back to when it was made current".into()),
    }
}

/// A generation step 8 made current itself: generation 1 on the first
/// start, or a factory update (T08-14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activation {
    pub generation: GenerationId,
    pub previous: Option<GenerationId>,
    /// `factory` or `factory_update`.
    pub source: &'static str,
    /// Why a factory update dropped the overlay (it did not pass the check
    /// on the new factory layer), if it did.
    pub overlay_dropped: Option<String>,
    /// A factory update's overlay entries (`<domain>:<path>`) that kept
    /// their own content over a factory file the new layer changed (T08
    /// §4.1, release item 30). Sorted; empty when there are none, at the
    /// first start, and when the overlay was dropped (nothing was kept).
    pub conflicts: Vec<String>,
    /// `conflicts` is exact; false when the earlier factory layer's listing
    /// could not be read and every overlay path the new layer has was
    /// counted (an upper bound, ADR 0007).
    pub conflicts_exact: bool,
}

/// How many conflicts `generation.activated` lists by path; the rest are
/// counted (`conflicts_unlisted`).
pub const CONFLICTS_LISTED: usize = 32;

/// `generation.activated` for what step 8 made current (T04 §4.3 status:
/// the audit used not to show either). A dropped overlay is in the record,
/// the operator's notice besides the log. `rederived`: written at a later
/// start from the generation's metadata (`data.rederived: true`).
async fn record_activation(
    audit: &AuditLog,
    activated: &Activation,
    rederived: bool,
    now: DateTime<Utc>,
) -> Result<(), StartupFailure> {
    let generation = activated.generation;
    let conflicts = activated.conflicts.len();
    let summary = match (activated.source, &activated.overlay_dropped) {
        ("factory", _) => format!("generation {generation}: the factory layer, on the first start"),
        (_, Some(_)) => format!(
            "generation {generation}: a new factory layer; the overlay was dropped (it did not pass the check)"
        ),
        _ if conflicts > 0 && !activated.conflicts_exact => format!(
            "generation {generation}: a new factory layer; the overlay may keep its own content in up to {conflicts} file(s) it also changed (the earlier factory listing could not be read)"
        ),
        _ if conflicts > 0 => format!(
            "generation {generation}: a new factory layer; the overlay keeps its own content in {conflicts} file(s) it also changed"
        ),
        _ => format!("generation {generation}: a new factory layer"),
    };
    let mut event = AuditEvent::new("generation.activated", Principal::Kernel, summary);
    event.generation = Some(generation);
    event.data = json!({
        "generation": generation,
        "previous": activated.previous,
        "source": activated.source,
        "overlay_dropped": activated.overlay_dropped,
        // `kept` or `dropped` for a factory update; `null` at the first
        // start, when there is no overlay.
        "overlay": match (activated.source, &activated.overlay_dropped) {
            ("factory", _) => None,
            (_, Some(_)) => Some("dropped"),
            (_, None) => Some("kept"),
        },
        "conflicts": conflicts,
        "conflict_paths": activated.conflicts.iter().take(CONFLICTS_LISTED).collect::<Vec<_>>(),
        "conflicts_unlisted": conflicts.saturating_sub(CONFLICTS_LISTED),
        // False: `conflicts` counts every overlay path the new layer has
        // (the earlier listing could not be read), an upper bound.
        "conflicts_exact": activated.conflicts_exact,
    });
    if rederived {
        event.data["rederived"] = json!(true);
    }
    audit
        .append(event, Durability::Sync, now)
        .await
        .map(|_| ())
        .map_err(|e| audit_failure(&e))
}

/// What steps 8–10 refuse in a generation, checked on its view at `view`
/// before it is made current (T04-12: the fallback at the start, #336
/// review minor 1): its `harness.toml` (step 8's budgets), its rules with
/// the built-in ones (step 9), and its model files on the built-in
/// registry (step 10; a key not stored only warns, so none are needed).
/// `Err` is the first refusal.
pub(crate) fn startable(
    paths: &Paths,
    view: &Path,
    generation: GenerationId,
) -> Result<(), String> {
    let read = |relative: &str| match fs::read_to_string(view.join(relative)) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {relative}: {e}")),
    };
    if let Some(text) = read("harness.toml")? {
        andromeda_harness::HarnessToml::parse(&text, true)
            .map_err(|e| format!("harness.toml: {e}"))?;
    }
    rules_of(
        paths,
        view,
        Active {
            generation,
            good: None,
        },
    )
    .map_err(|f| f.message)?;
    let builtin = paths.builtin_providers();
    let builtin = fs::read_to_string(&builtin)
        .map_err(|e| format!("cannot read {}: {e}", builtin.display()))?;
    andromeda_gateway::registry::compile_models(
        &builtin,
        read("models/providers.toml")?.as_deref(),
        read("models/routes.toml")?.as_deref(),
        &andromeda_gateway::SecretIndex::default(),
    )
    .map(drop)
    .map_err(|e| format!("models/: {e}"))
}

/// Step 8's refusal of the active generation for one of its files.
fn generation_unusable(active: Active, message: &str) -> StartupFailure {
    StartupFailure::new(
        Step::Generation,
        "no_usable_generation",
        format!("generation {} (current): {message}", active.generation),
        unusable_generation_fix(
            Some(active.generation),
            active.good,
            "an image defect (T12) if the file is the factory default; otherwise drop the \
             overlay with `sudo andromeda rescue factory-reset --level harness`",
        ),
    )
}

/// A file of the active generation's view, `None` when absent.
fn generation_file(
    paths: &Paths,
    active: Active,
    relative: &str,
) -> Result<Option<String>, StartupFailure> {
    match fs::read_to_string(paths.harness_view().join(relative)) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(generation_unusable(
            active,
            &format!("cannot read {relative}: {e}"),
        )),
    }
}

/// Step 8: the current generation's `[budget]` for the gateway (F05 §3.2;
/// none without a `harness.toml`). One that does not validate refuses the
/// start: the gateway never runs without the budgets the generation sets.
fn generation_budgets(
    paths: &Paths,
    active: Active,
) -> Result<andromeda_gateway::meter::Budgets, StartupFailure> {
    crate::gateway::generation_budgets(paths).map_err(|message| {
        StartupFailure::new(
            Step::Generation,
            "no_usable_generation",
            format!("generation {} (current): {message}", active.generation),
            unusable_generation_fix(
                Some(active.generation),
                active.good,
                "an image defect (T12) if its harness.toml is the factory default; otherwise \
                 drop the overlay with `sudo andromeda rescue factory-reset --level harness`",
            ),
        )
    })
}

/// Step 9: the built-in rules and the active generation's `policy/*.toml`
/// (read through the `harness` link step 8 set; none is fine). Rules that
/// fail only with the generation's files are the generation's
/// (`generation_policy_invalid`, naming it), never an image defect.
fn load_rules(paths: &Paths, active: Active) -> Result<RuleSet, StartupFailure> {
    rules_of(paths, &paths.harness_view(), active)
}

/// [`load_rules`] for the view at `view`.
fn rules_of(paths: &Paths, view: &Path, active: Active) -> Result<RuleSet, StartupFailure> {
    let current = active.generation;
    compile_rules_in(paths, view).map_err(|e| match e {
        RulesError::Builtin(message) => StartupFailure::new(
            Step::Policy,
            "builtin_policy_invalid",
            message,
            "image defect (T12)",
        ),
        // T04 §4.3 says step 9 falls back as step 8 does; this build does not.
        RulesError::Generation(message) => StartupFailure::new(
            Step::Policy,
            "generation_policy_invalid",
            format!("generation {current} (current): {message}"),
            unusable_generation_fix(
                Some(current),
                active.good,
                "an image defect (T12) if its policy/ is the factory defaults; otherwise \
                 drop the overlay with `sudo andromeda rescue factory-reset --level harness`",
            ),
        ),
    })
}

/// Why the rules do not compile: the image's own, or with the current
/// generation's files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RulesError {
    Builtin(String),
    Generation(String),
}

impl std::fmt::Display for RulesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Builtin(m) | Self::Generation(m) => f.write_str(m),
        }
    }
}

/// The built-in rules with the `policy/*.toml` of the generation the
/// `harness` link names: step 9, and the reload after an activation
/// (T04-11). Ring 0 comes first in every evaluation, so a generation's
/// rules cannot shadow it (T02).
pub(crate) fn compile_rules(paths: &Paths) -> Result<RuleSet, RulesError> {
    compile_rules_in(paths, &paths.harness_view())
}

/// [`compile_rules`] for the view at `view`: also a `good` view the start
/// checks before it falls back to it (#336 review minor 1).
fn compile_rules_in(paths: &Paths, view: &Path) -> Result<RuleSet, RulesError> {
    let policy_dir = view.join("policy");
    let builtin_path = paths.builtin_policy();
    let builtin = fs::read_to_string(&builtin_path)
        .map_err(|e| RulesError::Builtin(format!("cannot read {}: {e}", builtin_path.display())))?;
    let mut files: Vec<PathBuf> = match fs::read_dir(&policy_dir) {
        Ok(entries) => entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            return Err(RulesError::Generation(format!(
                "cannot read {}: {e}",
                policy_dir.display()
            )));
        }
    };
    files.sort();
    let texts = files
        .iter()
        .map(|p| {
            fs::read_to_string(p)
                .map(|t| (p.display().to_string(), t))
                .map_err(|e| RulesError::Generation(format!("cannot read {}: {e}", p.display())))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let generation: Vec<RuleSource<'_>> = texts
        .iter()
        .map(|(name, text)| RuleSource { name, text })
        .collect();
    let workspace = paths.workspace();
    let vars = PathVars {
        andromeda_home: paths.home().to_owned(),
        workspace: workspace.clone(),
        lisa_home: paths.lisa_home(),
        aliases: paths
            .workspace_aliases()
            .into_iter()
            .map(|a| (a, workspace.clone()))
            .collect(),
    };
    let name = builtin_path.display().to_string();
    let compile = |generation: &[RuleSource<'_>]| {
        RuleSet::compile(
            RuleSource {
                name: &name,
                text: &builtin,
            },
            generation,
            &vars,
        )
    };
    compile(&generation).map_err(|e| match compile(&[]) {
        // The image is to blame only when its rules fail on their own.
        Err(alone) => RulesError::Builtin(format!(
            "{} does not compile: {alone}",
            builtin_path.display()
        )),
        Ok(_) => RulesError::Generation(format!(
            "its policy does not compile with the built-in rules: {e}"
        )),
    })
}

/// Write `daemon.stopping` (synced), then flush and stop the writer.
async fn stop(writer: &Writer, audit: &AuditLog, reason: &str, failure: Option<&StartupFailure>) {
    let mut event = AuditEvent::new("daemon.stopping", Principal::Kernel, "andromedad stopping");
    event.data = match failure {
        Some(f) => json!({"reason": reason, "step": f.step.number(), "code": f.code}),
        None => json!({"reason": reason}),
    };
    if let Err(error) = audit.append(event, Durability::Sync, Utc::now()).await {
        tracing::error!(%error, "could not write daemon.stopping");
    }
    if let Err(error) = writer.flush().await {
        tracing::error!(%error, "could not flush the storage writer");
    }
    let writer = writer.clone();
    match tokio::task::spawn_blocking(move || writer.shutdown()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::error!(%error, "could not stop the storage writer"),
        Err(error) => tracing::error!(%error, "the storage writer did not stop"),
    }
}

#[derive(Clone)]
struct HealthState {
    started_at: DateTime<Utc>,
    /// Step 7's posture, summarized (F06 §3.2).
    context: Arc<crate::kernel::BootContext>,
    stop: Arc<crate::stop::EmergencyStop>,
    writer: Writer,
    volume_schema: u32,
    safe_mode: crate::safe_mode::SafeMode,
    /// Whether the executor service opened (T06-10): one that did not is
    /// its own reason in the health body (#349 review).
    executor_open: bool,
    /// The tool account's home and uid, when the executor opened: the
    /// health body says why runs would be refused (`executor.tool_home`,
    /// release item 57).
    tool_home: Option<(PathBuf, u32)>,
    /// A drift escalation (T08 §4.9) makes the status at most `degraded`.
    drift: Arc<crate::drift::DriftGuard>,
    /// The drift scan's effective interval (`drift.interval_seconds`).
    drift_interval: Duration,
    /// F06 §3.2's `generation` (T04-12): a failed verification of the
    /// current generation makes the status `degraded`.
    generation: Arc<crate::health_generation::GenerationView>,
}

/// The posture in force as `GET /v2/health` summarizes it (F06 §3.2).
fn posture_summary(context: &crate::kernel::BootContext) -> Value {
    use andromeda_runtime::sessions::KernelContext as _;
    let snapshot = context.snapshot();
    let p = &snapshot.posture;
    json!({
        "kind": p.kind, "boundary": p.boundary,
        "principal_separation": p.principal_separation, "egress_control": p.egress_control,
        "degraded_count": p.degraded.len(), "digest": snapshot.posture_digest,
    })
}

/// What `GET /v2/health` reads for one answer, and the automatic good mark
/// for one look (release item 50): the same inputs, so the same status.
struct HealthRead {
    stop: crate::stop::StopView,
    writable: bool,
    safe_mode: crate::safe_mode::HealthView,
    drift: Option<crate::drift::Escalation>,
    /// Release item 37: why skill text is not adopted now, and since when.
    held: Option<crate::drift::AdoptionHold>,
    /// Numbers and flags only: the same for every principal (F06 §3.7).
    generation: Option<crate::health_generation::GenerationHealth>,
}

impl HealthState {
    async fn read(&self) -> HealthRead {
        use andromeda_runtime::sessions::KernelContext as _;
        HealthRead {
            stop: self.stop.view(),
            writable: self.writer.failure().is_none(),
            safe_mode: self
                .safe_mode
                .health()
                .as_of(self.context.snapshot().generation),
            drift: self.drift.escalation(),
            held: self.drift.adoption_hold(),
            generation: self.generation.get().await,
        }
    }
}

impl HealthRead {
    /// F06 §3.2: the first that holds. At most `degraded` while a startup
    /// step is not run (`PENDING_STEPS`, also listed in `daemon.started`),
    /// the executor service did not open (#349 review), drift is escalated
    /// (T08 §4.9), or the current generation failed its verification
    /// (T04-12: a person rolls back or fixes it).
    fn status(&self, executor_open: bool) -> &'static str {
        #[allow(clippy::const_is_empty)] // empty once every step runs
        crate::health_generation::status(&crate::health_generation::StatusFacts {
            stopped: self.stop.stopped,
            audit_writable: self.writable,
            safe_mode: self.safe_mode.active,
            steps_pending: !PENDING_STEPS.is_empty(),
            executor_open,
            drift_escalated: self.drift.is_some(),
            current_verified: self.generation.and_then(|g| g.current_verified),
        })
    }
}

/// What the automatic good mark reads and writes (release item 50): the
/// health inputs, the store, the supervisor's critical services, the
/// audit log, and the observer of this run.
#[derive(Clone)]
struct GoodSources {
    health: HealthState,
    paths: Paths,
    audit: AuditLog,
    supervisor: Option<Arc<crate::supervisor::Supervisor>>,
    mark: Arc<crate::good_mark::GoodMark>,
}

impl GoodSources {
    async fn facts(&self) -> Result<crate::good_mark::Facts, String> {
        let read = self.health.read().await;
        let status = read.status(self.health.executor_open);
        let paths = self.paths.clone();
        let (current, marked_good, tainted, journal_pending) =
            tokio::task::spawn_blocking(move || -> Result<_, String> {
                let store =
                    andromeda_harness::store::GenerationStore::open(&paths.generations_dir())
                        .map_err(|e| e.to_string())?;
                let current = store
                    .pointers()
                    .map_err(|e| e.to_string())?
                    .current
                    .ok_or("no current generation")?;
                let meta = store.meta(current).map_err(|e| e.to_string())?;
                Ok((
                    current,
                    meta.marked_good_at.is_some(),
                    meta.tainted,
                    crate::good_mark::journal_pending(&paths),
                ))
            })
            .await
            .map_err(|e| e.to_string())??;
        // Healthy means every critical service reported `Ready` (the
        // coordinator, 2026-12-20): no supervisor (services not started)
        // and any other state count as not healthy.
        let (services_started, critical_failed, critical_ready, critical_starts) =
            match &self.supervisor {
                None => (false, false, false, crate::good_mark::critical_starts([])),
                Some(supervisor) => {
                    use crate::supervisor::ServiceState;
                    let status = supervisor.status();
                    let critical = || status.iter().filter(|service| service.critical);
                    (
                        true,
                        critical().any(|service| service.state == ServiceState::Failed),
                        critical().all(|service| service.state == ServiceState::Ready),
                        crate::good_mark::critical_starts(
                            critical().map(|service| (service.name.as_str(), service.ready_at)),
                        ),
                    )
                }
            };
        // The health object may still name the generation before (it is
        // kept for its TTL): only one that names this current counts.
        let current_verified = read
            .generation
            .filter(|g| g.current == current)
            .and_then(|g| g.current_verified);
        Ok(crate::good_mark::Facts {
            current,
            marked_good,
            tainted,
            current_verified,
            status,
            journal_pending,
            services_started,
            critical_failed,
            critical_ready,
            critical_starts,
        })
    }

    async fn observe(
        &self,
        clock: (DateTime<Utc>, tokio::time::Instant),
    ) -> Result<crate::good_mark::Tick, String> {
        // A look that cannot be made interrupts the window: unknown is not
        // healthy (ADR 0007).
        let facts = match self.facts().await {
            Ok(facts) => facts,
            Err(e) => {
                self.mark.interrupt();
                return Err(e);
            }
        };
        let store =
            match andromeda_harness::store::GenerationStore::open(&self.paths.generations_dir()) {
                Ok(store) => store,
                Err(e) => {
                    self.mark.interrupt();
                    return Err(e.to_string());
                }
            };
        self.mark
            .observe(
                facts,
                clock,
                crate::good_mark::window(&self.paths),
                &store,
                &self.audit,
            )
            .await
    }

    /// Look every [`crate::good_mark::TICK`] until `stop`.
    async fn watch(self, mut stop: tokio::sync::watch::Receiver<bool>) {
        loop {
            tokio::select! {
                () = tokio::time::sleep(crate::good_mark::TICK) => {}
                _ = stop.wait_for(|s| *s) => return,
            }
            if let Err(e) = self
                .observe((Utc::now(), tokio::time::Instant::now()))
                .await
            {
                tracing::warn!(error = %e, "the automatic good mark could not look");
            }
        }
    }
}

/// `GET /v2/health` (F06 §3.2), with what this build knows; the parts that
/// come with later steps are `null`.
async fn health(
    State(s): State<HealthState>,
    axum::Extension(caller): axum::Extension<crate::listen::Caller>,
) -> Json<Value> {
    let now = Utc::now();
    let read = s.read().await;
    let status = read.status(s.executor_open);
    let HealthRead {
        stop,
        writable,
        safe_mode,
        drift,
        held,
        generation,
    } = read;
    let stopped = stop.stopped;
    // The pending item's `why` is free text: an allowlist for `viewer`
    // and `tool` (F06 §3.7).
    let safe_mode = if matches!(caller.principal, Principal::Viewer | Principal::Tool) {
        json!(safe_mode.for_viewer())
    } else {
        json!(safe_mode)
    };
    let tail = s
        .writer
        .heads()
        .await
        .ok()
        .and_then(|mut h| h.remove(&LogId::new(AUDIT_LOG)));
    Json(json!({
        "status": status,
        "version": env!("CARGO_PKG_VERSION"),
        "api_version": 2,
        "volume_schema": s.volume_schema,
        "started_at": s.started_at,
        "uptime_seconds": (now - s.started_at).num_seconds().max(0),
        "build": null,
        "image": null,
        "stopped": {"active": stopped, "since": stop.since, "by": stop.by},
        "safe_mode": safe_mode,
        "generation": generation,
        "approvals": null,
        "posture": posture_summary(&s.context),
        // `tool_home`: why runs that need the tool account's home are
        // refused (`missing`, `not_a_directory`, `wrong_owner`,
        // `unreadable`; T06 §4.12.2 step 7), `null` when it is fine or the executor
        // did not open (release item 57).
        "executor": {
            "open": s.executor_open,
            "tool_home": s
                .tool_home
                .as_ref()
                .and_then(|(home, uid)| andromeda_executor::tool_home_check(home, Some(*uid)).err()),
        },
        // Counts only: the body is the same for every principal (F06 §3.2).
        "drift": {
            "escalated": drift.is_some(),
            "since": drift.as_ref().map(|d| d.since),
            "unreverted": drift.as_ref().map_or(0, |d| d.unreverted.len()),
            "truncated": drift.as_ref().map_or(0, |d| d.truncated.len()),
            // ADR 0007: clean only as of the last completed scan; `null`
            // before the first (F06 §3.2).
            "checked_at": s.drift.checked_at(),
            // The effective `drift.scan_interval_seconds` (T08 §4.9).
            "interval_seconds": s.drift_interval.as_secs(),
            // Release item 37: why skill text is not adopted now
            // (`verify_pending`, `current_unverified`), as the drift
            // handling last decided, and since when; `null` when it is not
            // held. A code, not a path: the same for every principal.
            "adoption_held": held.map(|h| h.code),
            "adoption_held_since": held.map(|h| h.since),
        },
        "audit": {"tail_seq": tail.as_ref().map(|t| t.seq), "tail_hash": tail.map(|t| t.hash),
                  "writable": writable},
        "disk": null,
    }))
}

impl Booted {
    /// The control socket's router with a guard of its own (tests drive
    /// it with `tower::ServiceExt::oneshot`; `serve` shares one guard
    /// between its listeners).
    pub fn control_router(&self) -> axum::Router {
        self.router_on(ListenerKind::Control)
    }

    /// [`Booted::control_router`] for `listener` (the viewer socket's,
    /// for the tests that every row it serves is redacted or refused).
    pub fn router_on(&self, listener: ListenerKind) -> axum::Router {
        let limits = &self.config.limits;
        let guard = Arc::new(Guard::new(
            Arc::clone(&self.stopped),
            limits.request_body_bytes,
            limits.change_body_bytes,
        ));
        self.router(listener, &guard)
    }

    /// [`Booted::control_router`] for the read-only listener
    /// (`viewer.sock`): every caller is `viewer`.
    pub fn viewer_router(&self) -> axum::Router {
        let limits = &self.config.limits;
        let guard = Arc::new(Guard::new(
            Arc::clone(&self.stopped),
            limits.request_body_bytes,
            limits.change_body_bytes,
        ));
        self.router(ListenerKind::Viewer, &guard)
    }

    /// The endpoint rows this kernel serves (the rest answer 404): what a
    /// test walks to check that every row open to `viewer` has a redactor
    /// (coordinator, 2026-12-06).
    #[must_use]
    pub fn mounted(&self) -> Vec<&'static endpoints::Endpoint> {
        self.routes().into_iter().map(|(e, _)| e).collect()
    }

    fn router(&self, listener: ListenerKind, guard: &Arc<Guard>) -> axum::Router {
        let entries = self.routes();
        let identifier = Arc::new(Identifier {
            listener,
            accounts: Arc::clone(&self.accounts),
        });
        endpoints::router(entries, identifier, guard)
    }

    /// Each served row with its handler.
    /// What `/v2/approvals` needs (F04 §5).
    fn approvals_state(&self) -> crate::approvals_api::ApprovalsState {
        crate::approvals_api::ApprovalsState {
            broker: self.approvals.clone(),
            owns: {
                let sessions = self.session_service.clone();
                Arc::new(
                    move |id| -> andromeda_runtime::sessions::PortFuture<'static, bool> {
                        let sessions = sessions.clone();
                        Box::pin(async move {
                            match sessions {
                                Some(s) => s.harness_owns(id).await,
                                None => false,
                            }
                        })
                    },
                )
            },
            stopped: Arc::clone(&self.stopped),
            agents: vec![self.accounts.harness, self.accounts.tool],
            // Check 2's base, from step 7's link at each decision (the
            // connection current then), never copied here once: the link
            // reconnects, and a new handshake may report another base
            // (#287 re-review). Only a delegated helper's base counts.
            cgroup_base: {
                let helper = self.helper.clone();
                Arc::new(move || {
                    crate::approvals_api::delegated_cgroup_base(helper.handshake().as_deref())
                })
            },
            origin: self.origin_check,
        }
    }

    /// What `GET /v2/harness` reads: the store and layout `/v2/changes`
    /// uses.
    fn harness_state(&self) -> crate::harness_route::HarnessState {
        crate::harness_route::HarnessState {
            store: self.changes.store.clone(),
            layout: self.changes.layout.clone(),
        }
    }

    /// What `/v2/generations` reads, and the applier its rollback uses.
    fn generations_state(&self) -> crate::generations_api::GenerationsState {
        crate::generations_api::GenerationsState {
            store: self.changes.store.clone(),
            layout: self.changes.layout.clone(),
            applier: self.applier.clone(),
            audit: self.audit.clone(),
            changes: self.paths.changes_dir(),
            parts: self.parts_cell.clone(),
            activations: self.changes.activations.clone(),
            service: self.changes.service.clone(),
        }
    }

    /// What `GET /v2/usage` reads (T05 §4.11.4).
    fn usage_state(&self) -> crate::usage_api::UsageState {
        crate::usage_api::UsageState {
            metering: Arc::clone(&self.model_gateway.metering),
            gateway: Arc::clone(&self.model_gateway.gateway),
        }
    }

    /// The automatic good mark's inputs and observer (release item 50).
    fn good_sources(&self) -> GoodSources {
        GoodSources {
            health: self.health_state(),
            paths: self.paths.clone(),
            audit: self.audit.clone(),
            supervisor: self.supervisor.clone(),
            mark: Arc::clone(&self.good_mark),
        }
    }

    /// What the automatic good mark finds now (release item 50).
    ///
    /// # Errors
    /// The store cannot be read.
    pub async fn good_facts(&self) -> Result<crate::good_mark::Facts, String> {
        self.good_sources().facts().await
    }

    /// One look of the automatic good mark at `clock`, the wall clock and
    /// the monotonic one (release item 50): `serve` makes one every
    /// [`crate::good_mark::TICK`]. A look that cannot be made starts the
    /// window again.
    ///
    /// # Errors
    /// The store cannot be read, or a due mark not audited or recorded.
    pub async fn observe_good(
        &self,
        clock: (DateTime<Utc>, tokio::time::Instant),
    ) -> Result<crate::good_mark::Tick, String> {
        self.good_sources().observe(clock).await
    }

    fn health_state(&self) -> HealthState {
        HealthState {
            started_at: self.started_at,
            context: Arc::clone(&self.context),
            stop: Arc::clone(&self.emergency),
            writer: self.writer.clone(),
            safe_mode: self.safe_mode.clone(),
            executor_open: self.executor.is_some(),
            tool_home: self
                .executor
                .as_ref()
                .map(|_| (crate::executor::tool_home(&self.paths), self.accounts.tool)),
            drift: Arc::clone(&self.drift),
            drift_interval: self.drift_interval,
            generation: Arc::clone(&self.generation_view),
            volume_schema: match &self.volume {
                VolumeStatus::Initialized { version } | VolumeStatus::Current { version } => {
                    *version
                }
                VolumeStatus::Migrated { to, .. } => *to,
            },
        }
    }

    fn routes(&self) -> Vec<(&'static endpoints::Endpoint, MethodRouter)> {
        let health_state = self.health_state();
        let tasks = crate::task_routes(Arc::new(self.tasks.clone()));
        let secrets = crate::secrets::SecretsState {
            store: Arc::clone(&self.secrets),
            gateway: Arc::clone(&self.model_gateway.gateway),
            audit: self.audit.clone(),
        };
        let services = crate::services::ServicesState {
            supervisor: self.supervisor.clone(),
            audit: self.audit.clone(),
            safe_mode: self.safe_mode.clone(),
        };
        let audit = crate::audit_api::AuditState {
            audit: self.audit.clone(),
            sessions: self.session_service.clone(),
        };
        let exec = crate::exec::ExecState {
            exec: self.exec.clone(),
        };
        let approvals = self.approvals_state();
        let models = crate::models_api::ModelsState {
            ports: self.model_gateway.ports(),
        };
        let changes = self.changes.clone();
        let sessions = crate::session_routes::SessionsState {
            sessions: self.session_service.clone(),
        };
        ENDPOINTS
            .iter()
            .filter_map(|e| {
                let method = e.method();
                let route: MethodRouter = match (method, e.path()) {
                    (_, "/v2/health") => get(health).with_state(health_state.clone()),
                    (_, "/v2/whoami") => get(endpoints::whoami),
                    (_, "/v2/posture") => {
                        get(crate::posture::get).with_state(Arc::clone(&self.posture))
                    }
                    (_, "/v2/exec") => {
                        axum::routing::post(crate::exec::exec).with_state(exec.clone())
                    }
                    (_, "/v2/exec/{id}/signal") => {
                        axum::routing::post(crate::exec::signal).with_state(exec.clone())
                    }
                    (_, path) if path.starts_with("/v1/tasks") => tasks
                        .iter()
                        .find(|(p, _)| *p == path)
                        .map(|(_, r)| r.clone())?,
                    (_, "/v2/secrets") => get(crate::secrets::list).with_state(secrets.clone()),
                    (_, path) if path.starts_with("/v2/approvals") => {
                        approvals_route(path, &approvals)?
                    }
                    (_, path) if path.starts_with("/v2/models/") => models_route(path, &models)?,
                    (_, "/v2/audit") => get(crate::audit_api::query).with_state(audit.clone()),
                    (_, "/v2/audit/export") => {
                        axum::routing::post(crate::audit_api::export).with_state(audit.clone())
                    }
                    (_, "/v2/stop-all") => axum::routing::post(crate::stop::stop_all)
                        .with_state(Arc::clone(&self.emergency)),
                    (_, "/v2/resume") => axum::routing::post(crate::stop::resume)
                        .with_state(Arc::clone(&self.emergency)),
                    (method, path) if path.starts_with("/v2/changes") => {
                        change_route(method, path, &changes)?
                    }
                    (method, path) if path.starts_with("/v2/sessions") => {
                        sessions_route(method.as_ref(), path, &sessions)?
                    }
                    (_, "/v2/harness") => {
                        get(crate::harness_route::get).with_state(self.harness_state())
                    }
                    (_, path) if path.starts_with("/v2/generations") => {
                        generations_route(path, &self.generations_state())?
                    }
                    (_, "/v2/usage") => get(crate::usage_api::get).with_state(self.usage_state()),
                    (Some(m), "/v2/secrets/{name}") if m == axum::http::Method::PUT => {
                        axum::routing::put(crate::secrets::put).with_state(secrets.clone())
                    }
                    (Some(m), "/v2/secrets/{name}") if m == axum::http::Method::DELETE => {
                        axum::routing::delete(crate::secrets::delete).with_state(secrets.clone())
                    }
                    (_, "/v2/services") => get(crate::services::list).with_state(services.clone()),
                    (Some(m), "/v2/services/{name}/restart") if m == axum::http::Method::POST => {
                        axum::routing::post(crate::services::restart).with_state(services.clone())
                    }
                    _ => return None,
                };
                Some((e, route))
            })
            .collect()
    }

    /// The listeners step 12 binds: the control socket (0666, security
    /// from peer credentials and the endpoint table) and the read-only
    /// viewer socket unless switched off.
    fn sockets(&self) -> Vec<(ListenerKind, PathBuf)> {
        let mut out = vec![(
            ListenerKind::Control,
            self.config.control_socket(&self.paths),
        )];
        if let Some(viewer) = self.config.viewer_socket(&self.paths) {
            out.push((ListenerKind::Viewer, viewer));
        }
        out
    }

    /// One round of maintenance: the sessions' (T03 §4.9.4: expiry, idle
    /// subagents, retention, the audit and the ledger), then the approvals':
    /// expiry, the cancellation of what can never be decided or used again
    /// (`ApprovalBroker::cancel_stale`: the items of sessions no longer
    /// open, which `session_closed` missed, and calls asked under another
    /// generation or posture), and retention (F04 §5.2). Each part runs
    /// whatever the others did; failures are logged. [`Booted::serve`] runs
    /// it every [`MAINTAIN_EVERY`].
    pub async fn maintain(&self, now: DateTime<Utc>) {
        self.maintainer().run(now).await;
    }

    fn maintainer(&self) -> Maintainer {
        Maintainer {
            sessions: self.session_service.clone(),
            approvals: self.approvals.clone(),
            context: Arc::clone(&self.context),
        }
    }

    /// Stop without serving: write `daemon.stopping` and stop the writer.
    pub async fn stop(self, reason: &str) {
        stop(&self.writer, &self.audit, reason, None).await;
    }

    /// F07 §4.1: serving a while with no critical service failing settles
    /// this start ([`crate::start_recovery::Settling`]).
    fn settling(&self) -> crate::start_recovery::Settling {
        crate::start_recovery::Settling::start(
            self.paths.clone(),
            self.safe_mode.clone(),
            self.started_at,
        )
    }

    /// Step 12's sockets, all bound; at the first that cannot be, the
    /// start is refused (recorded and audited).
    async fn bind_sockets(
        &self,
    ) -> Result<Vec<(ListenerKind, PathBuf, std::os::unix::net::UnixListener)>, StartupFailure>
    {
        let mut bound = Vec::new();
        for (kind, path) in self.sockets() {
            let parent = path.parent().map(Path::to_owned);
            let listener = parent
                .as_deref()
                .map_or(Ok(()), |dir| create_dirs(dir, RUNTIME_MODE))
                .map_err(|e| {
                    StartupFailure::new(
                        Step::Listeners,
                        "socket_in_use",
                        format!("cannot create the directory of {}: {e}", path.display()),
                        "check the runtime directory",
                    )
                })
                .and_then(|()| listen::bind_socket(&path, 0o666));
            match listener {
                Ok(l) => bound.push((kind, path, l)),
                Err(failure) => {
                    record_failure(&self.paths, &failure, Utc::now());
                    // Not the generation's to answer for (F07-A6).
                    crate::start_recovery::forgive(&self.paths, self.started_at);
                    stop(&self.writer, &self.audit, "startup_failed", Some(&failure)).await;
                    return Err(failure);
                }
            }
        }
        Ok(bound)
    }

    /// Step 12, then serve until `shutdown` resolves; then stop accepting,
    /// give requests in flight [`SHUTDOWN_GRACE`], write `daemon.stopping`
    /// and stop the writer.
    ///
    /// # Errors
    /// `socket_in_use` when a listener cannot be bound (after
    /// `daemon.stopping` is written).
    pub async fn serve(
        mut self,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), StartupFailure> {
        let limits = &self.config.limits;
        let guard = Arc::new(Guard::new(
            Arc::clone(&self.stopped),
            limits.request_body_bytes,
            limits.change_body_bytes,
        ));
        // One budget for all listeners (T04 §4.13), from the configuration.
        let conn_limits = listen::ConnLimits::new(
            usize::try_from(limits.max_connections).unwrap_or(usize::MAX),
            listen::IDLE_TIMEOUT,
        );
        let bound = self.bind_sockets().await?;
        let _ = fs::remove_file(self.paths.logs_dir().join("startup-failure.json"));
        // Step 10's listener is served from here on, before step 13
        // starts LISA, whose model requests go through it.
        let gateway = self.model_gateway.serve();
        // Step 13, once the control socket is bound (LISA connects to it),
        // then step 14: the scheduler and the pid file, and READY=1 once
        // the listeners serve.
        self.start_services();
        self.start_scheduler();
        self.set_parts(Arc::new(self.kernel_parts()));
        let start_verify = self.verify_at_start();
        let pid_file = self.write_pid_file();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let mut background = Background::default();
        // T04-11: the drift scan while serving (T08 §4.9).
        let drift = Arc::clone(&self.drift).watch(self.drift_interval, rx.clone());
        // Release item 50: the automatic good mark (T08 §4.10).
        background.add(
            "the automatic good mark",
            tokio::spawn(self.good_sources().watch(rx.clone())),
        );
        let mut servers = tokio::task::JoinSet::new();
        // Maintenance every minute until the stop (T03 §4.9.4, F04 §5.2).
        servers.spawn(self.maintainer().every_minute(rx.clone()));
        for (kind, path, listener) in bound {
            let router = self.router(kind, &guard);
            let mut rx = rx.clone();
            let conn_limits = Arc::clone(&conn_limits);
            tracing::info!(socket = %path.display(), ?kind, "listening");
            servers.spawn(async move {
                let stop = async move {
                    let _ = rx.wait_for(|s| *s).await;
                };
                if let Err(error) =
                    listen::serve_unix_limited(listener, router, stop, conn_limits).await
                {
                    tracing::error!(%error, "listener failed");
                }
            });
        }
        let settling = self.settling();
        // The posture kept current (T07 §4.8) until shutdown.
        background.add("the posture's upkeep", {
            let mut rx = rx.clone();
            tokio::spawn(crate::posture::maintain(
                Arc::clone(&self.posture),
                self.config.spawner_socket(&self.paths),
                self.helper.clone(),
                crate::posture::Intervals::default(),
                async move {
                    let _ = rx.wait_for(|s| *s).await;
                },
            ))
        });
        self.notify_ready();
        background.add("the changes' upkeep", self.change_upkeep(&rx));
        shutdown.await;
        tracing::info!("shutting down");
        settling.stopped();
        // A start's verification still running is cut short: its result is
        // not recorded, so the next start verifies again.
        if let Some(verifying) = start_verify {
            verifying.abort();
        }
        let _ = tx.send(true);
        self.shut_down(gateway, background, servers, (drift, pid_file))
            .await;
        Ok(())
    }

    /// The drift scan at shutdown (T04-11, #372 review): the pass in
    /// progress finishes (its reverts audited, their proposals handed
    /// over), then the proposals on their way, all within `limit`; what is
    /// still running then is cut short, and a proposal cut short is
    /// audited. An adoption cut short is caught up by the next start's
    /// step 8.
    async fn stop_drift(&self, mut pass: tokio::task::JoinHandle<()>, limit: Duration) {
        let deadline = tokio::time::Instant::now() + limit;
        if tokio::time::timeout_at(deadline, &mut pass).await.is_err() {
            tracing::warn!("the drift scan's pass did not finish in time: cut short");
            pass.abort();
        }
        self.drift.finish(deadline).await;
    }

    /// The shutdown after the listeners stopped accepting (T04 §4.3),
    /// within init's 30 s ([`SERVICES_SHUTDOWN`] has the budget).
    async fn shut_down(
        &self,
        gateway: Option<tokio::task::JoinHandle<()>>,
        background: Background,
        mut servers: tokio::task::JoinSet<()>,
        (drift, pid_file): (tokio::task::JoinHandle<()>, bool),
    ) {
        // The gateway stops accepting with the control sockets, at once;
        // its requests in flight run on while the services stop.
        if let Some(gateway) = gateway {
            gateway.abort();
            let _ = gateway.await;
        }
        // The scheduler stops (no new run, its runs killed and given back)
        // while the requests in flight get their grace: both within 5 s.
        let requests = async {
            if tokio::time::timeout(SHUTDOWN_GRACE, async {
                while servers.join_next().await.is_some() {}
            })
            .await
            .is_err()
            {
                tracing::warn!("requests still running after the grace period; closing them");
                servers.abort_all();
            }
        };
        // The drift scan's pass and proposals, and the applies and rollbacks
        // running, finish alongside, within the same 5 s. An activation cut
        // short must have ended before the services stop: its verification
        // would find `lisa` gone and roll the generation back.
        tokio::join!(
            // And so do the background tasks, the three together.
            background.finish(SHUTDOWN_GRACE),
            self.stop_scheduler(SCHEDULER_SHUTDOWN),
            requests,
            self.stop_drift(drift, SHUTDOWN_GRACE),
            self.changes
                .activations
                .finish(tokio::time::Instant::now() + SHUTDOWN_GRACE)
        );
        // TERM, then KILL after each service's grace, in reverse start
        // order (T04 §4.6, shutdown), within SERVICES_SHUTDOWN.
        if let Some(supervisor) = &self.supervisor
            && !supervisor.shutdown(SERVICES_SHUTDOWN).await
        {
            tracing::warn!(
                "services still stopping after {}s; the helper kills them when the daemon disconnects",
                SERVICES_SHUTDOWN.as_secs()
            );
        }
        // LISA is stopped: its token goes with it now (the next start would
        // revoke it anyway), and LISA gets a new one at its next start.
        self.model_gateway.revoke_lisa().await;
        self.model_gateway.drain().await;
        if pid_file {
            Self::remove_pid_file(&self.paths.pid_file());
        }
        stop(&self.writer, &self.audit, "signal", None).await;
    }

    /// Step 14: `Paths::pid_file()`, for doctor's offline branch (F06 §4,
    /// T10 §4.8) once the scheduler has started. One that cannot be written
    /// is logged; the start goes on (step 14 has no failure of its own).
    /// `true` when written, so the shutdown removes it.
    fn write_pid_file(&self) -> bool {
        let path = self.paths.pid_file();
        let written = path
            .parent()
            .map_or(Ok(()), |dir| create_dirs(dir, RUNTIME_MODE))
            .and_then(|()| crate::ready::write_pid_file(&path, std::process::id()));
        match written {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "the pid file could not be written");
                false
            }
        }
    }

    /// At shutdown, before `daemon.stopping`: the pid file goes if it is
    /// still this process's.
    fn remove_pid_file(path: &Path) {
        if let Err(error) = crate::ready::remove_pid_file(path, std::process::id()) {
            tracing::warn!(%error, path = %path.display(), "the pid file could not be removed");
        }
    }

    /// Step 14's last part: `READY=1` to `$NOTIFY_SOCKET`, once, after the
    /// scheduler, the pid file and the listeners. Nothing when unset.
    fn notify_ready(&self) {
        match crate::ready::notify_ready(self.notify_socket.as_deref()) {
            Ok(true) => tracing::info!("READY=1 sent to $NOTIFY_SOCKET"),
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "READY=1 could not be sent to $NOTIFY_SOCKET"),
        }
    }

    /// T08-7: the changes follow the broker and are retained while the
    /// kernel serves, until `stop` turns true.
    fn change_upkeep(
        &self,
        stop: &tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let mut stop = stop.clone();
        tokio::spawn(crate::change_routes::maintain(
            self.changes.service.clone(),
            self.changes.store.clone(),
            async move {
                let _ = stop.wait_for(|s| *s).await;
            },
        ))
    }

    /// Startup step 13 (T04-6 part 2): the supervisor over `lisa` and the
    /// generation's services, spawning through step 7's helper link, with
    /// safe mode watching its critical failures, the emergency stop's hooks
    /// on it, and new personal mounts restarting what runs (T06 §4.14).
    /// While no helper is connected the services wait for one (the longest
    /// backoff, uncounted); during an emergency stop every service is
    /// registered `stopped`, and the resume starts it.
    pub fn start_services(&mut self) {
        let link = Arc::new(self.helper.clone()) as Arc<dyn crate::supervisor::Launch>;
        self.start_services_with(Some(link));
    }

    /// Every mechanism the helper reports it has; without a helper yet,
    /// Landlock and seccomp. Through the link, each spawn requires what the
    /// helper connected at that moment reports instead.
    fn requirements(&self) -> andromeda_executor::proto::Requirements {
        self.helper.handshake().map_or(
            andromeda_executor::proto::Requirements {
                landlock: true,
                seccomp: true,
                cgroup: false,
            },
            |caps| crate::start::requirements(&caps),
        )
    }

    /// T08 §4.8 step 9 at the start (T04 §4.3 step 8): the current
    /// generation, when it has no verification result and is a change's or
    /// a factory update's, checked once the kernel serves
    /// ([`crate::activation::verify_at_start`]), in the background. A
    /// change's generation that fails is rolled back, and its record
    /// settles `rolled_back`; a factory update that fails stays current,
    /// its failed result the person's item. Not while safe mode holds
    /// services (their `service.ready` would fail for being held), nor
    /// without the parts to check against. Until the task ends, however it
    /// ends, applies answer 409 `start_verification_pending` (the window is
    /// opened here, before `serve`'s listeners accept; coordinator,
    /// 2026-12-14, #467): the verification holds no journal.
    pub fn verify_at_start(&self) -> Option<tokio::task::JoinHandle<()>> {
        use crate::activation::{AtStart, Parts as _, Settle, Settled, verify_at_start};
        if self.safe_mode.active() {
            tracing::info!("safe mode: the current generation is not verified at this start");
            return None;
        }
        let parts = Arc::clone(self.parts.as_ref()?);
        let layout = match crate::start_recovery::layout(&self.paths) {
            Ok(layout) => layout,
            Err(e) => {
                tracing::error!(error = %e.message, "the start's verification has no layout");
                return None;
            }
        };
        let settle = Settle {
            store: self.changes.store.clone(),
            layout,
            // The executor's package step comes with T08-10 (#380): a
            // rollback here leaves what the change installed.
            packages: Arc::new(andromeda_harness::apply::NoPackages),
            audit: Arc::new(self.audit.clone()),
            apt_deferred: true,
        };
        let paths = self.paths.clone();
        let changes = self.changes.service.clone();
        let window = self.parts_cell.start_verifying();
        Some(tokio::spawn(async move {
            let _window = window;
            let now = Utc::now();
            let Some(done) = verify_at_start(&settle, &*parts, &paths, now).await else {
                return;
            };
            match done {
                AtStart::Change {
                    change,
                    settled: Settled::RolledBack { failed, .. },
                } => {
                    let failures = failed
                        .failures
                        .into_iter()
                        .map(|(check, _)| check)
                        .collect();
                    let outcome = crate::changes::Recovered::RolledBack { failures };
                    if let Err(e) = changes.recovered(change, outcome, Utc::now()).await {
                        tracing::error!(%change, error = %e, "the rolled-back change's record could not be settled");
                    }
                }
                AtStart::Change {
                    change,
                    settled: Settled::Unrecovered { why, .. },
                } => {
                    // Current although not verified: the context names it
                    // (#378 review), its failed result the person's item.
                    if let Ok(Some(current)) = settle.store.pointers().map(|p| p.current) {
                        parts.settled(current);
                    }
                    tracing::error!(%change, %why, "the current generation was not verified at the start and was not rolled back: it stays, for a person");
                }
                AtStart::Change {
                    change,
                    settled: Settled::Verified(_),
                } => {
                    if let Err(e) = changes.verified_at_start(change, Utc::now()).await {
                        tracing::error!(%change, error = %e, "the verified change's record could not say so");
                    }
                }
                AtStart::Change {
                    change,
                    settled: Settled::Superseded { current, .. },
                } => {
                    // Another activation made `current` current (applies and
                    // rollbacks are refused meanwhile, so not an operator's):
                    // that activation settles itself. Not a failure, so not
                    // the person's item; the record says why it stays
                    // unverified (coordinator, 2026-12-14).
                    tracing::info!(%change, %current, "the change was superseded during the start's verification: nothing rolled back");
                    if let Err(e) = changes.superseded_at_start(change, Utc::now()).await {
                        tracing::error!(%change, error = %e, "the superseded change's record could not say so");
                    }
                }
                other => tracing::info!(outcome = ?other, "the start's verification is done"),
            }
        }))
    }

    /// Steps 13 and 14 are up: activations reload and verify through
    /// `parts`, the production applier's included (T08-7 part 2).
    pub fn set_parts(&mut self, parts: Arc<crate::activation::KernelParts>) {
        self.parts_cell
            .set(Arc::clone(&parts) as Arc<dyn crate::activation::Parts>);
        self.parts = Some(parts);
    }

    /// The parts an activation reloads (T04-11): the kernel context, and
    /// steps 13 and 14's supervisor and scheduler as they are now.
    #[must_use]
    pub fn kernel_parts(&self) -> crate::activation::KernelParts {
        let parts = crate::activation::KernelParts::new(
            self.paths.clone(),
            Arc::clone(&self.context),
            self.supervisor.clone(),
            self.scheduler.clone(),
        )
        .with_gateway(self.model_gateway.ports());
        match &self.executor {
            Some(exec) => parts
                .with_selftests(Arc::clone(exec) as Arc<dyn crate::selftest::SelftestRunner>)
                .with_present(Arc::new(crate::packages::ExecPackages::new(
                    Arc::clone(exec),
                    self.paths.clone(),
                    Arc::clone(&self.context),
                    crate::executor::egress_proxy(exec),
                ))),
            None => parts,
        }
    }

    /// Shutdown: no new scheduled run; those running are killed, their
    /// tokens revoked and their sessions closed, within `limit`.
    async fn stop_scheduler(&self, limit: Duration) {
        if let Some(scheduler) = &self.scheduler {
            scheduler.stop(limit).await;
        }
    }

    /// Startup step 14 (T04-9): the current generation's schedules, each
    /// run spawned through step 7's helper link with a token from steps
    /// 10–11. It runs during an emergency stop too, skipping every run
    /// while the stop lasts, so a resume needs nothing from it; likewise
    /// while safe mode is active. Only after step 13 started its
    /// supervisor, whose start installs the stop's hooks (the gateway's
    /// revokes every run token): without them no schedule runs (#325
    /// review), so no run token is ever issued that a stop could not
    /// revoke.
    pub fn start_scheduler(&mut self) {
        let link = Arc::new(self.helper.clone()) as Arc<dyn crate::supervisor::Launch>;
        self.start_scheduler_with(link, Arc::new(crate::scheduler::SystemClock));
    }

    /// [`Booted::start_scheduler`] with a helper and a clock of the
    /// caller's (tests).
    pub fn start_scheduler_with(
        &mut self,
        launch: Arc<dyn crate::supervisor::Launch>,
        clock: Arc<dyn crate::scheduler::Clock>,
    ) {
        if self.supervisor.is_none() {
            tracing::error!(
                "step 13 started no supervisor, so the emergency stop's hooks are not installed: \
                 step 14 runs no schedule"
            );
            return;
        }
        let Some(sessions) = self.session_service.clone() else {
            tracing::error!("no session service: step 14 runs no schedule");
            return;
        };
        let loaded = crate::scheduler::load(&self.paths);
        let cfg =
            crate::supervisor::SupervisorConfig::from_config(&self.config.supervisor, &self.paths);
        let runner = crate::scheduler::Runner {
            paths: self.paths.clone(),
            sessions,
            runs: Arc::clone(&self.gateway_start.runs),
            launch,
            stopped: Arc::clone(&self.stopped),
            safe_mode: self.safe_mode.clone(),
            preflight: Arc::clone(&self.lisa_preflight),
            basic: crate::supervisor::BasicRequests {
                path: "/usr/local/bin:/usr/bin:/bin".into(),
                network: andromeda_core::NetworkNeed::GatewayOnly,
                require: self.requirements(),
            },
            logs_dir: self.paths.logs_dir(),
            log_max_bytes: cfg.log_max_bytes,
            log_keep: cfg.log_keep,
            clock,
        };
        self.scheduler = Some(crate::scheduler::Scheduler::start(runner, loaded));
    }

    /// [`Booted::start_services`] spawning through `launch` (tests give a
    /// helper of their own).
    pub fn start_services_with(&mut self, launch: Option<Arc<dyn crate::supervisor::Launch>>) {
        use crate::start::{Services, ServicesStart, start_services};
        let hidden = Arc::clone(&self.hidden_at_spawn);
        let reqs = self.requirements();
        let paths = self.paths.clone();
        let fallback = self.generation;
        let logs = self.paths.logs_dir();
        let started = start_services(&ServicesStart {
            paths: &self.paths,
            deployment_profile: match self.config.profile {
                crate::config::Profile::Cli => "cli",
                crate::config::Profile::Gui => "gui",
            },
            cfg: crate::supervisor::SupervisorConfig::from_config(
                &self.config.supervisor,
                &self.paths,
            ),
            launch,
            requirements: reqs,
            lisa: Arc::clone(&self.gateway_start.lisa),
            preflight: Arc::clone(&self.lisa_preflight),
            posture: {
                use andromeda_runtime::sessions::KernelContext as _;
                let context = Arc::clone(&self.context);
                Arc::new(move || Arc::clone(&context.snapshot().posture))
            },
            hidden: Arc::clone(&hidden),
            // The proxy behind step 10's listener: `lisa`'s `harness-*`.
            egress: Some(andromeda_executor::EgressConfig {
                credentials: Arc::clone(&self.model_gateway.egress_credentials),
                listen: self.model_gateway.addr,
            }),
            audit: Arc::new(self.audit.clone()) as Arc<dyn crate::supervisor::ServiceAudit>,
            // The running kernel does not roll back (T04-12): until T04-11
            // part 2's reload ports it cannot take a new generation's rules
            // and services while it runs. Nothing is recorded as tried, so
            // the next start makes the rollback, before step 9.
            on_critical: Some(Arc::new(crate::safe_mode::Entry::new(
                self.safe_mode.clone(),
                Arc::new(move || generations_now(&paths, fallback)),
                Arc::new(crate::safe_mode::NoRollback),
            ))),
            held: &self.held,
            stopped: Arc::clone(&self.stopped),
            logs_dir: &logs,
        });
        match started {
            Services::Started(supervisor, parked) => {
                // An emergency stop and its resume reach the services now.
                self.emergency.set_hooks(Arc::new(
                    crate::start::KernelStopHooks::new(
                        Arc::clone(&supervisor),
                        self.safe_mode.clone(),
                        self.model_gateway.stop_switch(),
                        &parked,
                    )
                    .with_helper(self.helper.clone())
                    .with_executor(self.executor.clone()),
                ));
                if self.held == crate::safe_mode::AtStart::Recovered {
                    lisa_ready_ends_safe_mode(self.safe_mode.clone(), Arc::clone(&supervisor));
                }
                // Runs as long as the posture does (the daemon's life).
                drop(crate::start::restart_on_new_mounts(
                    self.posture.changes(),
                    Arc::clone(&supervisor),
                    hidden,
                    crate::start::MOUNT_SETTLE,
                ));
                self.supervisor = Some(supervisor);
            }
            Services::NoHelper => {
                tracing::warn!("no privileged helper (step 7): no service is started");
            }
            Services::Failed(e) => {
                tracing::error!(error = %e, "step 13 started no service");
            }
        }
    }
}

/// What [`Booted::maintain`] works on, cheap to move to its task.
struct Maintainer {
    sessions: Option<SessionService>,
    approvals: crate::approvals::ApprovalBroker,
    /// The generation and posture now in force.
    context: Arc<crate::kernel::BootContext>,
}

impl Maintainer {
    /// [`Self::run`] every [`MAINTAIN_EVERY`], the first a minute after
    /// start, until `stop` turns true.
    async fn every_minute(self, mut stop: tokio::sync::watch::Receiver<bool>) {
        let stop = async move {
            let _ = stop.wait_for(|s| *s).await;
        };
        tokio::pin!(stop);
        let mut tick = tokio::time::interval(MAINTAIN_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tokio::select! {
                () = &mut stop => break,
                _ = tick.tick() => self.run(Utc::now()).await,
            }
        }
    }

    async fn run(&self, now: DateTime<Utc>) {
        if let Some(sessions) = &self.sessions {
            match sessions.maintain(now).await {
                Ok(report) if !report.failed.is_empty() => {
                    tracing::warn!(failed = ?report.failed, "session maintenance did not complete");
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "session maintenance did not run"),
            }
        }
        if let Err(e) = self.approvals.expire(now, false).await {
            tracing::warn!(error = %e, "overdue approvals could not be expired");
        }
        // Which sessions are open is the session service's to say: without
        // it, nothing is cancelled for that.
        if let Some(sessions) = &self.sessions {
            let snap = andromeda_runtime::sessions::KernelContext::snapshot(&*self.context);
            if let Err(e) = self
                .approvals
                .cancel_stale(
                    |id| sessions.is_open(id),
                    snap.generation,
                    &snap.posture_digest,
                    now,
                )
                .await
            {
                tracing::warn!(error = %e, "stale approvals could not be cancelled");
            }
        }
        if let Err(e) = self.approvals.retain(now).await {
            tracing::warn!(error = %e, "finished approvals could not be retained");
        }
    }
}

/// The current and good generations as the store says now (and whether
/// the current one is a rollback); the start's own generation, with no
/// `good`, if the store cannot be read: then no rollback is decided.
fn generations_now(paths: &Paths, fallback: GenerationId) -> crate::safe_mode::Generations {
    andromeda_harness::store::GenerationStore::open(&paths.generations_dir())
        .ok()
        .and_then(|store| crate::safe_mode::Generations::read(&store).ok())
        .unwrap_or(crate::safe_mode::Generations {
            current: fallback,
            good: None,
            rolled_back_to: None,
        })
}

/// After a rollback the start made (F07 §4.3, `AtStart::Recovered`): the
/// marker goes once `lisa` is ready (`SafeMode::lisa_ready`), not before.
fn lisa_ready_ends_safe_mode(
    safe_mode: crate::safe_mode::SafeMode,
    supervisor: Arc<crate::supervisor::Supervisor>,
) {
    tokio::spawn(async move {
        loop {
            let ready = supervisor.status().into_iter().any(|s| {
                s.name == andromeda_lisa::launch::SERVICE
                    && s.state == crate::supervisor::ServiceState::Ready
            });
            if ready {
                match safe_mode.lisa_ready().await {
                    Ok(_) => return,
                    Err(error) => {
                        tracing::warn!(%error, "safe mode could not be ended after lisa became ready");
                    }
                }
            }
            tokio::time::sleep(LISA_READY_POLL).await;
        }
    });
}

/// How often step 13 looks whether `lisa` became ready after a rollback.
const LISA_READY_POLL: Duration = Duration::from_millis(500);

#[cfg(test)]
mod tests {
    use super::*;

    /// The shutdown's wait for the background tasks has one limit for all
    /// of them: two that never end cost it once, not twice (or for ever,
    /// as before), and are cut short; one that ends with the signal is
    /// waited for, and one that panicked holds nothing up.
    #[tokio::test]
    async fn the_background_tasks_share_one_limit() {
        struct Ended(Arc<std::sync::Mutex<Vec<&'static str>>>, &'static str);
        impl Drop for Ended {
            fn drop(&mut self) {
                self.0.lock().unwrap().push(self.1);
            }
        }
        let ended = Arc::new(std::sync::Mutex::new(Vec::new()));
        let guard = |name| Ended(Arc::clone(&ended), name);
        let mut background = Background::default();
        for name in ["hangs", "hangs too"] {
            let guard = guard(name);
            background.add(
                name,
                tokio::spawn(async move {
                    let _guard = guard;
                    std::future::pending::<()>().await;
                }),
            );
        }
        let ends = guard("ends");
        background.add(
            "ends",
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                drop(ends);
            }),
        );
        background.add("panics", tokio::spawn(async { panic!("on purpose") }));
        let began = std::time::Instant::now();
        let limit = Duration::from_millis(500);
        tokio::time::timeout(Duration::from_secs(20), background.finish(limit))
            .await
            .expect("the wait has a limit");
        let took = began.elapsed();
        assert!(took >= limit && took < 2 * limit, "{took:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut ended = ended.lock().unwrap().clone();
        assert_eq!(ended.remove(0), "ends");
        ended.sort_unstable();
        assert_eq!(ended, ["hangs", "hangs too"], "cut short");
    }
}
