//! The posture in `andromedad` (T07 §4.8, §4.9; the daemon side of T07-9
//! and T07-10): startup step 7 determines it from the environment report
//! and the helper's handshake, writes `posture.determined` and puts it in
//! the kernel context; it is determined again when the mount table
//! changes (looked at every 60 s), every 300 s, and when the helper
//! connects, goes away or reports other capabilities. `GET /v2/posture`
//! shows it by principal.
//!
//! A digest equal to the one in force records nothing (only the report
//! and the explanation kept are replaced); startup always records. When
//! the digest changes, the new posture goes into the kernel context whole,
//! so envelopes and approvals of the old one go stale by themselves
//! (T02 step 0, T03 §4.12). A posture is put in force only once its record
//! is written, and what the helper link publishes (a reconnected client,
//! a lowered report) only once the posture it leads to is recorded. A
//! refused record is tried again at every later look, with the helper
//! input it carried, until it is written (#313 re-review): a lost helper or
//! a lowered report is never forgotten while the audit log refuses.
//!
//! Not here yet: ending tool executions and restarting services for new
//! personal mounts (T06 §4.14) waits for the executor service in this
//! process; the pending approvals of an old digest are cancelled once the
//! broker can (#298); envelopes of the old digest are re-signed once T03
//! can (#308), until then they are refused as `envelope_stale`;
//! `generation_activated`, `host_shares_changed` and `harness_restarted`
//! wait for T08-7, T14 and T11.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use andromeda_core::{IsolationAttestation, Posture, Principal};
use andromeda_env::hostfs::{HostFs, SysQuery};
use andromeda_env::overrides::{DeployPosture, HarnessPosture, PostureConfig};
use andromeda_env::report::{
    EnvReport, IdentityFinding, NamespaceFacts, PackageChannelAnchors, PackageChannelFacts,
    PackageChannelMode, PackageChannelWithdrawn, SandboxFacts,
};
use andromeda_env::{
    EnvProbe as _, Evaluator, MountWatch, Outcome, PostureView, ProbeContext, Trigger,
};
use andromeda_executor::attest::{
    HandshakeFacts, handshake_facts, none_attestation, predicted_for,
};
use andromeda_executor::profile::Profile;
use andromeda_executor::proto::{
    AnchorMode, ChannelWithdrawn, HelperCapabilities, PackageManagerMode,
};
use andromeda_executor::spawner::client::{ControlEvent, SpawnerClient};
use andromeda_runtime::sessions::KernelContext as _;
use andromeda_runtime::{AuditError, AuditEvent, AuditLog, Durability};
use axum::extract::State;
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use tokio::sync::{Mutex, watch};

use crate::kernel::BootContext;
use crate::listen::Caller;

/// A connected helper: its control client and what its handshake reported.
#[derive(Clone)]
struct Linked {
    client: Arc<SpawnerClient>,
    handshake: Arc<HelperCapabilities>,
}

/// Step 7's link to the privileged helper (T04 §4.3): the connected
/// control client, or none. [`maintain`] replaces it when the helper goes
/// away and when it can be reached again, so later steps (the supervisor,
/// T04-6; the executor service, T06-10) take the current one each time
/// instead of keeping their own. Cloning shares the link.
///
/// Two capability reports, for two uses (#313 review):
/// - [`HelperLink::handshake`]: what the connection's handshake reported,
///   fixed for that connection. It is the floor for spawn requirements: a
///   mechanism available at the handshake must stay required (fail
///   closed, T06 §4.14), whatever the helper pushes later.
/// - [`HelperLink::reported`]: the latest report, pushes included, for the
///   posture only. A push can lower the posture, never the requirements.
///
/// [`maintain`] must be the first to subscribe to a new client's control
/// events: `SpawnerClient::subscribe` hands the pushes received since the
/// handshake to its first caller only.
///
/// A helper whose handshake reports no capabilities is not linked: nothing
/// can be predicted or required for it, so spawns stay refused (fail
/// closed). [`maintain`] connects again at the mount interval.
#[derive(Clone)]
pub struct HelperLink {
    linked: Arc<watch::Sender<Option<Linked>>>,
    /// The client alone, for [`HelperLink::subscribe`]: set with `linked`.
    clients: Arc<watch::Sender<Option<Arc<SpawnerClient>>>>,
    reported: Arc<watch::Sender<Option<Arc<HelperCapabilities>>>>,
    /// Every mechanism any connection's handshake reported: a reconnect to
    /// a weaker helper never lowers it ([`HelperLink::floor`]).
    floor: Arc<std::sync::Mutex<andromeda_executor::proto::Requirements>>,
}

impl std::fmt::Debug for HelperLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperLink")
            .field("connected", &self.linked.borrow().is_some())
            .field("clients", &self.clients.borrow().is_some())
            .field("reported", &self.reported.borrow().is_some())
            .field("floor", &self.floor())
            .finish()
    }
}

impl HelperLink {
    /// A link to `client` (with what its handshake reported), or to none.
    #[must_use]
    pub fn new(client: Option<SpawnerClient>) -> Self {
        let link = Self {
            linked: Arc::new(watch::channel(None).0),
            clients: Arc::new(watch::channel(None).0),
            reported: Arc::new(watch::channel(None).0),
            floor: Arc::new(std::sync::Mutex::new(
                andromeda_executor::proto::Requirements {
                    landlock: false,
                    seccomp: false,
                    cgroup: false,
                },
            )),
        };
        link.set(client);
        link
    }

    /// The executor's floor (#349 review): every mechanism a handshake on
    /// this link ever reported. Nothing before the first connection.
    #[must_use]
    pub fn floor(&self) -> andromeda_executor::proto::Requirements {
        *self
            .floor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The connected client, if any.
    #[must_use]
    pub fn current(&self) -> Option<Arc<SpawnerClient>> {
        self.linked.borrow().as_ref().map(|l| Arc::clone(&l.client))
    }

    /// What the current connection's handshake reported: the floor for
    /// spawn requirements, unchanged by later pushes. `None` without a
    /// helper.
    #[must_use]
    pub fn handshake(&self) -> Option<Arc<HelperCapabilities>> {
        self.linked
            .borrow()
            .as_ref()
            .map(|l| Arc::clone(&l.handshake))
    }

    /// The latest report (the handshake's, or a later push), for the
    /// posture. `None` without a helper.
    #[must_use]
    pub fn reported(&self) -> Option<Arc<HelperCapabilities>> {
        self.reported.borrow().clone()
    }

    /// Every change of the connected client: a new one after a reconnect,
    /// `None` when the helper went away. The receiver starts at the current
    /// client and sees every change after it (#313 re-review: no change can
    /// fall between reading the start and subscribing).
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<Option<Arc<SpawnerClient>>> {
        self.clients.subscribe()
    }

    /// Every change of the latest report.
    #[must_use]
    pub fn subscribe_reported(&self) -> watch::Receiver<Option<Arc<HelperCapabilities>>> {
        self.reported.subscribe()
    }

    /// The readiness signal: resolves with a connected client, at once if
    /// there is one.
    pub async fn connected(&self) -> Arc<SpawnerClient> {
        let mut rx = self.linked.subscribe();
        loop {
            if let Some(linked) = rx.borrow_and_update().as_ref() {
                return Arc::clone(&linked.client);
            }
            // The sender lives as long as any link, `self` included.
            if rx.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// A new connection (with its handshake's report) or none; a client
    /// whose handshake reports no capabilities counts as none. The report
    /// goes first, so whoever sees the new client also sees what it
    /// reported.
    fn set(&self, client: Option<SpawnerClient>) {
        let linked = client.and_then(|client| {
            let handshake = Arc::new(handshake_capabilities(&client)?);
            Some(Linked {
                client: Arc::new(client),
                handshake,
            })
        });
        if let Some(linked) = &linked {
            let mut floor = self
                .floor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *floor = crate::start::require_reported(*floor, Some(&linked.handshake), None);
        }
        self.reported
            .send_replace(linked.as_ref().map(|l| Arc::clone(&l.handshake)));
        let client = linked.as_ref().map(|l| Arc::clone(&l.client));
        self.linked.send_replace(linked);
        self.clients.send_replace(client);
    }

    fn set_reported(&self, caps: HelperCapabilities) {
        self.reported.send_replace(Some(Arc::new(caps)));
    }
}

/// A posture put in force, for those who act on a change (T07 §4.8; the
/// supervisor ends tool executions and restarts services for new personal
/// mounts, T06 §4.14).
#[derive(Clone, Debug)]
pub struct PostureChange {
    pub posture: Arc<Posture>,
    pub digest: String,
    /// Personal mounts this posture has and the one before did not.
    pub new_personal_mounts: Vec<PathBuf>,
}

/// How often [`maintain`] looks again (T07 §4.8).
#[derive(Clone, Copy, Debug)]
pub struct Intervals {
    /// The mount table compared with the last look, and the helper tried
    /// again while it is away: 60 s (where `POLLPRI` on
    /// `/proc/self/mountinfo` is not used).
    pub mounts: Duration,
    /// The posture determined again regardless (cgroup limits): 300 s.
    pub periodic: Duration,
}

impl Default for Intervals {
    fn default() -> Self {
        Self {
            mounts: Duration::from_secs(60),
            periodic: Duration::from_secs(300),
        }
    }
}

/// How long startup waits for the helper's handshake.
pub const HELPER_TIMEOUT: Duration = Duration::from_secs(5);

/// What the environment report is collected with, fixed at startup.
#[derive(Clone)]
pub struct Inputs {
    /// The deployment configuration's `[posture]` (Ring 0).
    pub deploy: DeployPosture,
    /// The active generation's `harness.toml`, for its `[posture]` (Ring 1).
    pub harness_toml: PathBuf,
    /// The three account UIDs resolved at startup (step 2).
    pub identity: IdentityFinding,
    /// `ANDROMEDA_HOME` and every spelling of the workspace (rule M5).
    pub ours: Vec<PathBuf>,
    /// Every spelling of the workspace (rule M5h).
    pub workspace: Vec<PathBuf>,
    pub host_channel_vsock: bool,
    /// Step 10's listener carries T06's egress proxy, and executions get
    /// their credentials from it (T06 §4.9.3): without the kernel's packet
    /// filter, egress is at least `cooperative` (T07 §4.2), not `none`.
    pub egress_proxy_running: bool,
    /// The default sandbox profile (`workspace`), which the handshake's
    /// features and the executor's attestation are predicted for; why it
    /// is unavailable otherwise.
    pub profile: Result<Arc<Profile>, String>,
    pub fs: Arc<dyn HostFs>,
    pub sys: Arc<dyn SysQuery>,
}

struct Inner {
    evaluator: Evaluator,
    watch: MountWatch,
    helper: Option<HelperCapabilities>,
}

/// The posture in force and what it is determined from.
pub struct PostureState {
    inner: Mutex<Inner>,
    inputs: Inputs,
    context: Arc<BootContext>,
    audit: AuditLog,
    changes: watch::Sender<Option<PostureChange>>,
}

impl std::fmt::Debug for PostureState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostureState").finish_non_exhaustive()
    }
}

/// Why the posture could not be determined or recorded. Either way the
/// posture in force does not change.
#[derive(Debug, thiserror::Error)]
pub enum PostureError {
    #[error(transparent)]
    Evaluate(#[from] andromeda_env::evaluate::EvaluateError),
    #[error("the audit log refused posture.determined: {0}")]
    Audit(#[from] AuditError),
    #[error("the environment report could not be collected: {0}")]
    Collect(String),
}

impl PostureState {
    /// The mount watch starts here, before the first report is collected,
    /// so a mount added in between is a change at the next look (T07 §4.8).
    #[must_use]
    pub fn new(inputs: Inputs, context: Arc<BootContext>, audit: AuditLog) -> Self {
        let watch = MountWatch::new(&*inputs.fs);
        Self {
            inner: Mutex::new(Inner {
                evaluator: Evaluator::new(),
                watch,
                helper: None,
            }),
            inputs,
            context,
            audit,
            changes: watch::channel(None).0,
        }
    }

    /// Every posture put in force, startup's first; `None` before it.
    #[must_use]
    pub fn changes(&self) -> watch::Receiver<Option<PostureChange>> {
        self.changes.subscribe()
    }

    /// Determine the posture for `trigger` with the helper's capabilities
    /// as last seen (`helper`, when given, replaces them first). Returns
    /// whether a new posture was recorded and put in force.
    ///
    /// The decision is made on a copy, kept only once its record is
    /// written: a refused record leaves the posture in force, the
    /// evaluator, the helper's capabilities and the kernel context as they
    /// were (#313 review). The caller passes the same input again later
    /// ([`maintain`] does at every look), or the helper input is lost.
    ///
    /// # Errors
    /// The report cannot be collected, the posture or the report cannot be
    /// digested, or the audit log refuses the record.
    pub async fn evaluate(
        &self,
        trigger: Trigger,
        helper: Option<Option<HelperCapabilities>>,
        now: DateTime<Utc>,
    ) -> Result<bool, PostureError> {
        let mut inner = self.inner.lock().await;
        let caps = match helper {
            Some(helper) => helper,
            None => inner.helper.clone(),
        };
        let report = self.collect(caps.clone(), now).await?;
        let cfg = PostureConfig {
            deploy: self.inputs.deploy.clone(),
            harness: report.1,
            ..PostureConfig::default()
        };
        let mut next = inner.evaluator.clone();
        let outcome = next.evaluate(trigger, report.0, &cfg, now)?;
        let Outcome::Determined(determined) = outcome else {
            inner.evaluator = next;
            inner.helper = caps;
            // The digest stays, but what the executor can vouch for may
            // not (#313 review): a push that keeps the posture can still
            // change the prediction.
            self.refresh_attestation(inner.helper.as_ref());
            return Ok(false);
        };
        let record = &determined.record;
        let mut event = AuditEvent::new(
            "posture.determined",
            Principal::Kernel,
            format!("posture {}", determined.summary),
        );
        event.data =
            serde_json::to_value(record).map_err(andromeda_env::evaluate::EvaluateError::from)?;
        self.audit.append(event, Durability::Sync, now).await?;
        // Recorded: now in force.
        inner.evaluator = next;
        inner.helper = caps;
        let executor = executor_attestation(
            inner.helper.as_ref(),
            self.inputs.profile.as_deref().ok(),
            &record.posture,
        );
        let snapshot = self.context.snapshot();
        self.context
            .replace(andromeda_runtime::sessions::ContextSnapshot {
                posture: Arc::new(record.posture.clone()),
                posture_digest: record.digest.clone(),
                executor: Arc::new(executor),
                ..(*snapshot).clone()
            });
        // TODO(#298): cancel the approvals pending under the old digest
        // (`ApprovalBroker::cancel_stale`); until then they fail their own
        // digest check when decided (T02 step 0).
        if !determined.new_personal_mounts.is_empty() {
            tracing::warn!(
                mounts = ?determined.new_personal_mounts,
                "new personal mounts: tool executions and services must get new sandboxes (T06 §4.14)"
            );
        }
        self.changes.send_replace(Some(PostureChange {
            posture: Arc::new(record.posture.clone()),
            digest: record.digest.clone(),
            new_personal_mounts: determined.new_personal_mounts.clone(),
        }));
        Ok(true)
    }

    /// The executor's attestation for the posture in force, again: put in
    /// the context when it differs.
    fn refresh_attestation(&self, helper: Option<&HelperCapabilities>) {
        let snapshot = self.context.snapshot();
        let executor = executor_attestation(
            helper,
            self.inputs.profile.as_deref().ok(),
            &snapshot.posture,
        );
        if *snapshot.executor != executor {
            self.context
                .replace(andromeda_runtime::sessions::ContextSnapshot {
                    executor: Arc::new(executor),
                    ..(*snapshot).clone()
                });
        }
    }

    /// Collect the report and read the generation's `[posture]`, off the
    /// async runtime (both read files).
    async fn collect(
        &self,
        caps: Option<HelperCapabilities>,
        now: DateTime<Utc>,
    ) -> Result<(EnvReport, HarnessPosture), PostureError> {
        let inputs = self.inputs.clone();
        tokio::task::spawn_blocking(move || {
            let mut notes = Vec::new();
            let facts = match (&caps, &inputs.profile) {
                (Some(caps), Ok(profile)) => {
                    Some(sandbox_facts(handshake_facts(caps, profile)))
                }
                (Some(_), Err(why)) => {
                    notes.push(format!(
                        "the helper answered, but the default sandbox profile is unavailable ({why}): its handshake cannot be used"
                    ));
                    None
                }
                (None, _) => None,
            };
            let harness = harness_posture(&inputs.harness_toml, &mut notes);
            let mut report = andromeda_env::LinuxProbe.collect(&ProbeContext {
                fs: &*inputs.fs,
                sys: &*inputs.sys,
                sandbox: facts.as_ref(),
                // LISA is not started by this process yet (T11).
                harness_attestation: None,
                egress_proxy_running: inputs.egress_proxy_running,
                host_channel_vsock: inputs.host_channel_vsock,
                deploy: &inputs.deploy,
                identity: inputs.identity.clone(),
                ours: inputs.ours.clone(),
                workspace: inputs.workspace.clone(),
                arch: std::env::consts::ARCH,
                now,
            });
            report.notes.extend(notes);
            (report, harness)
        })
        .await
        .map_err(|e| PostureError::Collect(e.to_string()))
    }

    /// Whether the mount table differs from the last look.
    pub async fn mounts_changed(&self) -> bool {
        let mut inner = self.inner.lock().await;
        inner.watch.changed(&*self.inputs.fs)
    }

    /// `GET /v2/posture` for `principal`; `None` before the first
    /// evaluation.
    pub async fn view(&self, principal: Principal) -> Option<PostureView> {
        let inner = self.inner.lock().await;
        inner
            .evaluator
            .current()
            .map(|evaluated| andromeda_env::view(evaluated, principal))
    }

    /// The posture in force, if any.
    pub async fn posture(&self) -> Option<Posture> {
        let inner = self.inner.lock().await;
        inner
            .evaluator
            .current()
            .map(|e| e.decision.posture.clone())
    }
}

/// The handshake in the shape of T07's `SandboxFacts`, field for field
/// (`andromeda-env` does not depend on the executor).
fn sandbox_facts(h: HandshakeFacts) -> SandboxFacts {
    let channel = &h.root_package_manager;
    SandboxFacts {
        backend: h.backend,
        uid_separation: h.uid_separation,
        features: h.features,
        landlock_abi: h.landlock_abi,
        cgroup_delegated: h.cgroup_delegated,
        egress_filter: h.egress_filter,
        caps: h.caps,
        selftest_failed: h.selftest_failed,
        namespaces: NamespaceFacts {
            user: h.namespaces.user,
            mount: h.namespaces.mount,
            network: h.namespaces.network,
        },
        package_channel: Some(PackageChannelFacts {
            mode: match channel.mode {
                PackageManagerMode::Off => PackageChannelMode::Off,
                PackageManagerMode::Auto => PackageChannelMode::Auto,
                PackageManagerMode::On => PackageChannelMode::On,
            },
            available: channel.available,
            withdrawn: channel.withdrawn.map(|w| match w {
                ChannelWithdrawn::Integrity => PackageChannelWithdrawn::Integrity,
                ChannelWithdrawn::IntegrityUnknown => PackageChannelWithdrawn::IntegrityUnknown,
            }),
            anchors: match channel.anchors {
                AnchorMode::ReadOnly => PackageChannelAnchors::ReadOnly,
                AnchorMode::Detection => PackageChannelAnchors::Detection,
            },
        }),
    }
}

/// What the executor can vouch for under `posture`: predicted from the
/// handshake for the default profile, `none` without a helper.
fn executor_attestation(
    helper: Option<&HelperCapabilities>,
    profile: Option<&Profile>,
    posture: &Posture,
) -> IsolationAttestation {
    match (helper, profile) {
        (Some(caps), Some(profile)) => predicted_for(Some(caps), profile, posture),
        _ => none_attestation(posture.boundary),
    }
}

/// The active generation's `[posture]` overrides. A missing file has none;
/// one that cannot be read or parsed, or whose values T07 §4.7 refuses,
/// counts as the strictest (`force_kind = "personal"`, nothing waived,
/// nothing assumed), and the report says why.
fn harness_posture(path: &std::path::Path, notes: &mut Vec<String>) -> HarnessPosture {
    let strictest = HarnessPosture {
        force_personal: true,
        ..HarnessPosture::default()
    };
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return HarnessPosture::default(),
        Err(err) => {
            notes.push(format!(
                "{}: {err}; [posture] taken as force_kind = \"personal\"",
                path.display()
            ));
            return strictest;
        }
    };
    let parsed = andromeda_harness::HarnessToml::parse(&text, true)
        .map_err(|e| e.to_string())
        .and_then(|(manifest, _)| {
            let p = &manifest.posture;
            HarnessPosture::from_manifest(&p.force_kind, &p.not_personal, &p.assume_boundary)
                .map_err(|e| e.to_string())
        });
    parsed.unwrap_or_else(|why| {
        notes.push(format!(
            "{}: {why}; [posture] taken as force_kind = \"personal\"",
            path.display()
        ));
        strictest
    })
}

/// Connect to the helper and take its capabilities (startup step 7).
/// `None` when it cannot be reached in [`HELPER_TIMEOUT`]: the posture is
/// then determined without a sandbox, and executions are refused with
/// `sandbox_unavailable` (T04 §4.3).
pub async fn connect_helper(socket: &std::path::Path) -> Option<SpawnerClient> {
    match tokio::time::timeout(HELPER_TIMEOUT, SpawnerClient::connect(socket, "andromedad")).await {
        Ok(Ok(client)) => Some(client),
        Ok(Err(err)) => {
            tracing::warn!(socket = %socket.display(), %err, "the privileged helper cannot be reached");
            None
        }
        Err(_) => {
            tracing::warn!(socket = %socket.display(), "the privileged helper did not answer in time");
            None
        }
    }
}

/// The capabilities a connected helper reported in its handshake.
#[must_use]
pub fn handshake_capabilities(client: &SpawnerClient) -> Option<HelperCapabilities> {
    client.hello().capabilities.as_deref().cloned()
}

/// Runs until `stop` resolves: the mount comparison (`intervals.mounts`),
/// the periodic re-evaluation (`intervals.periodic`), and the helper's
/// connection: `helper_changed` when it reports other capabilities,
/// `helper_lost` when it goes away, `helper_connected` when it can be
/// reached again (tried at the mount interval).
///
/// The posture is recorded before the link publishes what led to it
/// (#313 review, #320 review): a reconnected client, or a lowered report,
/// becomes visible to spawners only once the posture it brings is in
/// force. A client whose posture cannot be recorded is not published; the
/// next look connects again. A lost helper is unpublished first.
///
/// A refused record is kept with the helper input it carried and passed
/// again at every mount and periodic look until it is written (#313
/// re-review): otherwise the evaluator would go on with the capabilities
/// of a helper that is gone, or that reports less, and the posture would
/// claim more protection than there is. Newer helper input replaces it.
pub async fn maintain(
    state: Arc<PostureState>,
    socket: PathBuf,
    helper: HelperLink,
    intervals: Intervals,
    stop: impl std::future::Future<Output = ()> + Send,
) {
    let mut mounts = tokio::time::interval(intervals.mounts);
    let mut periodic = tokio::time::interval(intervals.periodic);
    mounts.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    periodic.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Both fire at once first; startup has just evaluated.
    mounts.tick().await;
    periodic.tick().await;
    let mut events = helper.current().map(|client| client.subscribe());
    // The last evaluation the audit log refused, to pass again.
    let mut unrecorded: Option<Look> = None;
    tokio::pin!(stop);
    loop {
        let look = tokio::select! {
            () = &mut stop => return,
            _ = mounts.tick() => {
                if helper.current().is_none() {
                    let client = tokio::select! {
                        () = &mut stop => return,
                        client = connect_helper(&socket) => client,
                    };
                    if let Some(client) = client {
                        let caps = handshake_capabilities(&client);
                        let subscribed = client.subscribe();
                        match state.evaluate(Trigger::HelperConnected, Some(caps), Utc::now()).await {
                            Ok(_) => {
                                unrecorded = None;
                                events = Some(subscribed);
                                helper.set(Some(client));
                            }
                            Err(err) => tracing::error!(
                                %err,
                                "the reconnected helper's posture could not be recorded; not using it yet"
                            ),
                        }
                        continue;
                    }
                }
                let changed = state.mounts_changed().await;
                match unrecorded.take() {
                    Some(look) => look,
                    None if changed => Look { trigger: Trigger::MountsChanged, helper: Helper::AsRecorded },
                    None => continue,
                }
            }
            _ = periodic.tick() => unrecorded
                .take()
                .unwrap_or(Look { trigger: Trigger::Periodic, helper: Helper::AsRecorded }),
            event = next_event(events.as_mut()) => match event {
                Event::Pushed(caps) => Look {
                    trigger: Trigger::HelperChanged,
                    helper: Helper::Reports(caps),
                },
                Event::Missed => {
                    // Pushes were dropped: ask for the capabilities again.
                    let fresh = match helper.current() {
                        Some(client) => client.capabilities(true).await.ok(),
                        None => None,
                    };
                    let Some(caps) = fresh else { continue };
                    Look { trigger: Trigger::HelperChanged, helper: Helper::Reports(Box::new(caps)) }
                }
                Event::Lost => {
                    events = None;
                    helper.set(None);
                    Look { trigger: Trigger::HelperLost, helper: Helper::Gone }
                }
            },
        };
        let input = match &look.helper {
            Helper::AsRecorded => None,
            Helper::Gone => Some(None),
            Helper::Reports(caps) => Some(Some((**caps).clone())),
        };
        match state.evaluate(look.trigger, input, Utc::now()).await {
            Ok(_) => {
                unrecorded = None;
                // Recorded: a lowered report may be published now.
                if let Helper::Reports(caps) = look.helper
                    && helper.current().is_some()
                {
                    helper.set_reported(*caps);
                }
            }
            Err(err) => {
                tracing::error!(
                    %err,
                    trigger = ?look.trigger,
                    "the posture could not be determined again; trying again at the next look"
                );
                unrecorded = Some(look);
            }
        }
    }
}

/// One evaluation for [`maintain`]: what led to it and the helper input it
/// carries.
struct Look {
    trigger: Trigger,
    helper: Helper,
}

/// The helper's capabilities a [`Look`] goes by.
enum Helper {
    /// As last recorded.
    AsRecorded,
    /// The helper went away.
    Gone,
    /// What it reports now.
    Reports(Box<HelperCapabilities>),
}

enum Event {
    Pushed(Box<HelperCapabilities>),
    /// The receiver lagged: some pushes were dropped.
    Missed,
    Lost,
}

/// The next control event, or never without a connection.
async fn next_event(events: Option<&mut tokio::sync::broadcast::Receiver<ControlEvent>>) -> Event {
    let Some(events) = events else {
        return std::future::pending().await;
    };
    match events.recv().await {
        Ok(ControlEvent::CapabilitiesChanged(caps)) => Event::Pushed(caps),
        Ok(ControlEvent::Disconnected) | Err(tokio::sync::broadcast::error::RecvError::Closed) => {
            Event::Lost
        }
        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Event::Missed,
    }
}

/// `GET /v2/posture` (T07 §4.9): every principal the endpoint registry
/// lets in (all but `viewer`, which has no redactor yet, 00 §4.3) sees the
/// posture, its digest and why; only `operator` and `host` see the report. Startup
/// determines it before anything is served, so there is always one.
pub async fn get(
    State(state): State<Arc<PostureState>>,
    Extension(caller): Extension<Caller>,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    match state.view(caller.principal).await {
        Some(view) => Json(view).into_response(),
        None => crate::endpoints::error(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "the posture is not determined",
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("andromeda-posture-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("harness.toml")
    }

    /// The active generation's `[posture]`: none without the file, its
    /// values with it, and the strictest (forced personal, nothing waived
    /// or assumed) when it cannot be read or its values are refused; the
    /// report says why.
    #[test]
    fn the_generations_posture_table_is_read_and_fails_closed() {
        let mut notes = Vec::new();
        let missing = temp("missing");
        assert_eq!(
            harness_posture(&missing, &mut notes),
            HarnessPosture::default()
        );
        assert_eq!(notes, Vec::<String>::new());

        let path = temp("set");
        std::fs::write(
            &path,
            "schema = 1\n[posture]\nnot_personal = [\"/srv/data\"]\nassume_boundary = \"vm\"\n",
        )
        .unwrap();
        let set = harness_posture(&path, &mut notes);
        assert_eq!(set.not_personal, [PathBuf::from("/srv/data")]);
        assert_eq!(
            set.assume_boundary,
            Some(andromeda_core::MachineBoundary::Vm)
        );
        assert!(!set.force_personal);
        assert_eq!(notes, Vec::<String>::new());

        let strictest = HarnessPosture {
            force_personal: true,
            ..HarnessPosture::default()
        };
        for (name, text) in [
            ("broken", "schema = 1\n[posture\n"),
            (
                "refused",
                "schema = 1\n[posture]\nassume_boundary = \"none\"\n",
            ),
        ] {
            let path = temp(name);
            std::fs::write(&path, text).unwrap();
            let mut notes = Vec::new();
            assert_eq!(harness_posture(&path, &mut notes), strictest, "{name}");
            assert!(notes[0].contains("force_kind = \"personal\""), "{notes:?}");
        }
        let dir = temp("unreadable");
        let unreadable = dir.parent().unwrap().to_path_buf();
        let mut notes = Vec::new();
        // A directory where the file belongs cannot be read as one.
        assert_eq!(harness_posture(&unreadable, &mut notes), strictest);
        assert_eq!(notes.len(), 1);
    }
}
