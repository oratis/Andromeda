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
//! (T02 step 0, T03 §4.12).
//!
//! Not here yet: ending tool executions and restarting services for new
//! personal mounts (T06 §4.14) waits for the executor service in this
//! process; the pending approvals of an old digest are cancelled once the
//! broker can (#298); `generation_activated`, `host_shares_changed` and
//! `harness_restarted` wait for T08-7, T14 and T11.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use andromeda_core::{IsolationAttestation, Posture, Principal};
use andromeda_env::hostfs::{HostFs, SysQuery};
use andromeda_env::overrides::{DeployPosture, HarnessPosture, PostureConfig};
use andromeda_env::report::{
    IdentityFinding, NamespaceFacts, PackageChannelAnchors, PackageChannelFacts,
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
use tokio::sync::Mutex;

use crate::kernel::BootContext;
use crate::listen::Caller;

/// Step 7's link to the privileged helper (T04 §4.3): the connected
/// control client, or none. [`maintain`] replaces it when the helper goes
/// away and when it can be reached again, so later steps (the supervisor,
/// T04-6; the executor service, T06-10) take the current one each time
/// instead of keeping their own. Cloning shares the link.
#[derive(Clone)]
pub struct HelperLink {
    tx: Arc<tokio::sync::watch::Sender<Option<Arc<SpawnerClient>>>>,
    /// The connected helper's capabilities: its handshake's, then each
    /// `capabilities_changed` it pushes; `None` without a helper.
    caps: Arc<tokio::sync::watch::Sender<Option<Arc<HelperCapabilities>>>>,
}

impl std::fmt::Debug for HelperLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperLink")
            .field("connected", &self.tx.borrow().is_some())
            .field("capabilities", &self.caps.borrow().is_some())
            .finish()
    }
}

impl HelperLink {
    #[must_use]
    pub fn new(client: Option<SpawnerClient>) -> Self {
        let caps = client
            .as_ref()
            .and_then(handshake_capabilities)
            .map(Arc::new);
        Self {
            tx: Arc::new(tokio::sync::watch::channel(client.map(Arc::new)).0),
            caps: Arc::new(tokio::sync::watch::channel(caps).0),
        }
    }

    /// The connected helper's current capabilities (what its handshake
    /// reported, or what it pushed since); `None` without a helper.
    #[must_use]
    pub fn capabilities(&self) -> Option<Arc<HelperCapabilities>> {
        self.caps.borrow().clone()
    }

    /// Every change of the capabilities: a push, a reconnect, a loss.
    #[must_use]
    pub fn subscribe_capabilities(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<Arc<HelperCapabilities>>> {
        self.caps.subscribe()
    }

    /// The connected client, if any.
    #[must_use]
    pub fn current(&self) -> Option<Arc<SpawnerClient>> {
        self.tx.borrow().clone()
    }

    /// Every change of the link: a new client after a reconnect, `None`
    /// when the helper went away.
    #[must_use]
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<Option<Arc<SpawnerClient>>> {
        self.tx.subscribe()
    }

    /// The readiness signal: resolves with a connected client, at once if
    /// there is one.
    pub async fn connected(&self) -> Arc<SpawnerClient> {
        let mut rx = self.subscribe();
        loop {
            if let Some(client) = rx.borrow_and_update().clone() {
                return client;
            }
            // The sender lives as long as any link, `self` included.
            if rx.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// A new connection (with its handshake's capabilities) or none.
    /// The capabilities go first, so whoever sees the new client also sees
    /// what it reported.
    fn set(&self, client: Option<SpawnerClient>) {
        self.caps.send_replace(
            client
                .as_ref()
                .and_then(handshake_capabilities)
                .map(Arc::new),
        );
        self.tx.send_replace(client.map(Arc::new));
    }

    fn set_capabilities(&self, caps: HelperCapabilities) {
        self.caps.send_replace(Some(Arc::new(caps)));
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

/// How often the mount table is compared with the last look (T07 §4.8:
/// where `POLLPRI` on `/proc/self/mountinfo` is not used).
pub const MOUNT_INTERVAL: Duration = Duration::from_secs(60);
/// How often the posture is determined again regardless (cgroup limits).
pub const PERIODIC_INTERVAL: Duration = Duration::from_secs(300);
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
    changes: tokio::sync::watch::Sender<Option<PostureChange>>,
}

impl std::fmt::Debug for PostureState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostureState").finish_non_exhaustive()
    }
}

/// Why the posture could not be determined or recorded.
#[derive(Debug, thiserror::Error)]
pub enum PostureError {
    #[error(transparent)]
    Evaluate(#[from] andromeda_env::evaluate::EvaluateError),
    #[error("the audit log refused posture.determined: {0}")]
    Audit(#[from] AuditError),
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
            changes: tokio::sync::watch::channel(None).0,
        }
    }

    /// Every posture put in force, startup's first; `None` before it.
    #[must_use]
    pub fn changes(&self) -> tokio::sync::watch::Receiver<Option<PostureChange>> {
        self.changes.subscribe()
    }

    /// Determine the posture for `trigger` with the helper's capabilities
    /// as last seen (`helper`, when given, replaces them first). Returns
    /// whether a new posture was recorded and put in force.
    ///
    /// # Errors
    /// The posture or the report cannot be digested, or the audit log
    /// refuses the record: the posture in force does not change.
    pub async fn evaluate(
        &self,
        trigger: Trigger,
        helper: Option<Option<HelperCapabilities>>,
        now: DateTime<Utc>,
    ) -> Result<bool, PostureError> {
        let mut inner = self.inner.lock().await;
        if let Some(helper) = helper {
            inner.helper = helper;
        }
        let mut notes = Vec::new();
        let facts = match (&inner.helper, &self.inputs.profile) {
            (Some(caps), Ok(profile)) => Some(sandbox_facts(handshake_facts(caps, profile))),
            (Some(_), Err(why)) => {
                notes.push(format!(
                    "the helper answered, but the default sandbox profile is unavailable ({why}): its handshake cannot be used"
                ));
                None
            }
            (None, _) => None,
        };
        let harness = harness_posture(&self.inputs.harness_toml, &mut notes);
        let mut report = andromeda_env::LinuxProbe.collect(&ProbeContext {
            fs: &*self.inputs.fs,
            sys: &*self.inputs.sys,
            sandbox: facts.as_ref(),
            // LISA is not started by this process yet (T11).
            harness_attestation: None,
            egress_proxy_running: false,
            host_channel_vsock: self.inputs.host_channel_vsock,
            deploy: &self.inputs.deploy,
            identity: self.inputs.identity.clone(),
            ours: self.inputs.ours.clone(),
            workspace: self.inputs.workspace.clone(),
            arch: std::env::consts::ARCH,
            now,
        });
        report.notes.extend(notes);
        let cfg = PostureConfig {
            deploy: self.inputs.deploy.clone(),
            harness,
            ..PostureConfig::default()
        };
        let Outcome::Determined(determined) =
            inner.evaluator.evaluate(trigger, report, &cfg, now)?
        else {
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
        if let Err(err) = self.audit.append(event, Durability::Sync, now).await {
            // Not recorded, so not in force: the next evaluation decides
            // again from scratch.
            inner.evaluator = Evaluator::new();
            return Err(err.into());
        }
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

/// Runs until `stop` resolves: the 60 s mount comparison, the 300 s
/// re-evaluation, and the helper's connection (`helper_changed` when it
/// reports other capabilities, `helper_lost` when it goes away,
/// `helper_connected` when it can be reached again).
pub async fn maintain(
    state: Arc<PostureState>,
    socket: PathBuf,
    helper: HelperLink,
    stop: impl std::future::Future<Output = ()> + Send,
) {
    let mut mounts = tokio::time::interval(MOUNT_INTERVAL);
    let mut periodic = tokio::time::interval(PERIODIC_INTERVAL);
    mounts.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    periodic.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Both fire at once first; startup has just evaluated.
    mounts.tick().await;
    periodic.tick().await;
    let mut events = helper.current().map(|client| client.subscribe());
    tokio::pin!(stop);
    loop {
        let (trigger, caps) = tokio::select! {
            () = &mut stop => return,
            _ = mounts.tick() => {
                if helper.current().is_none()
                    && let Some(client) = connect_helper(&socket).await
                {
                    let caps = handshake_capabilities(&client);
                    events = Some(client.subscribe());
                    helper.set(Some(client));
                    (Trigger::HelperConnected, Some(caps))
                } else if state.mounts_changed().await {
                    (Trigger::MountsChanged, None)
                } else {
                    continue;
                }
            }
            _ = periodic.tick() => (Trigger::Periodic, None),
            event = next_event(events.as_mut()) => match event {
                Some(ControlEvent::CapabilitiesChanged(caps)) => {
                    helper.set_capabilities((*caps).clone());
                    (Trigger::HelperChanged, Some(Some(*caps)))
                }
                Some(ControlEvent::Disconnected) | None => {
                    events = None;
                    helper.set(None);
                    (Trigger::HelperLost, Some(None))
                }
            },
        };
        if let Err(err) = state.evaluate(trigger, caps, Utc::now()).await {
            tracing::error!(%err, ?trigger, "the posture could not be determined again");
        }
    }
}

/// The next control event, or never without a connection.
async fn next_event(
    events: Option<&mut tokio::sync::broadcast::Receiver<ControlEvent>>,
) -> Option<ControlEvent> {
    let Some(events) = events else {
        return std::future::pending().await;
    };
    loop {
        match events.recv().await {
            Ok(event) => return Some(event),
            // Missed some: the latest capabilities are asked for again by
            // the next `capabilities_changed`; keep listening.
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
        }
    }
}

/// `GET /v2/posture` (T07 §4.9): every principal sees the posture, its
/// digest and why; only `operator` and `host` see the report. Startup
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
