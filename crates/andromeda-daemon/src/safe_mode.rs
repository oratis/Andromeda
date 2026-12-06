//! Safe mode (F07 §3.3, §4.3, §5.1; T04-12).
//!
//! A critical service (LISA, or a generation's service with `critical =
//! true`) that reaches `Failed` in a crash loop puts the kernel in safe
//! mode:
//!
//! 1. `kernel/safe-mode` is written (0600, atomically), with
//!    `safe_mode.entered`; the supervisor's `service.exited` for the
//!    failure says `safe_mode: true`;
//! 2. if the current generation is not the known-good one, a good one
//!    exists, and no automatic rollback was tried for this generation yet
//!    ([`rollback_target`]), the kernel rolls back to it and verifies the
//!    result ([`Rollback`]); a verified rollback clears the marker
//!    (`safe_mode.cleared`, `how = "rolled_back"`);
//! 3. otherwise it stays: the service stays `Failed`, `GET /v2/health`
//!    says `safe_mode`, and at the next start the service is held (step 13
//!    does not start it) unless step 2 applies then.
//!
//! The marker survives restarts. It is cleared by `services restart
//! <name>` ([`SafeMode::clear`]), by a verified rollback, or by `rescue
//! clear-safe-mode`, which only deletes the file (T10 §4.8).
//!
//! A marker that exists but cannot be read counts as safe mode (fail
//! closed): every critical service is held, and no rollback is decided on
//! facts the kernel cannot read.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use andromeda_core::GenerationId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::supervisor::{BoxFut, CriticalFailure, ServiceAudit};

/// `kernel/safe-mode` (F07 §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    pub v: u8,
    pub entered_at: DateTime<Utc>,
    pub service: String,
    /// `crash_loop`.
    pub reason: String,
    pub restarts: usize,
    pub window_seconds: u64,
    pub last_exit: Option<MarkerExit>,
    /// The current generation when it was entered.
    pub generation: Option<u64>,
    pub good: Option<u64>,
    /// `None`: no rollback was tried (the current generation is the good
    /// one, there is none, or one was tried for it already).
    pub auto_rollback: Option<AutoRollback>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkerExit {
    pub code: Option<i32>,
    pub signal: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRollback {
    /// The generation it was tried for: never twice for the same one.
    pub attempted_for: u64,
    pub to: u64,
    /// The generation the rollback wrote, when it got that far.
    pub generation: Option<u64>,
    pub result: RollbackResult,
    pub failed_checks: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackResult {
    Recovered,
    Failed,
}

/// What is on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnDisk {
    Absent,
    Present(Marker),
    /// The file exists but cannot be read or parsed: safe mode all the
    /// same.
    Unreadable(String),
}

impl OnDisk {
    #[must_use]
    pub fn active(&self) -> bool {
        !matches!(self, Self::Absent)
    }
}

/// Read the marker at `path`.
#[must_use]
pub fn load(path: &Path) -> OnDisk {
    match fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<Marker>(&bytes) {
            Ok(m) if m.v == 1 => OnDisk::Present(m),
            Ok(m) => OnDisk::Unreadable(format!("marker version {}", m.v)),
            Err(e) => OnDisk::Unreadable(e.to_string()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => OnDisk::Absent,
        Err(e) => OnDisk::Unreadable(e.to_string()),
    }
}

/// Write the marker (0600; temporary file, fsync, rename, fsync of the
/// directory).
///
/// # Errors
/// I/O.
pub fn write(path: &Path, marker: &Marker) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(".safe-mode.{}.tmp", uuid::Uuid::new_v4()));
    let bytes = serde_json::to_vec(marker).map_err(std::io::Error::other)?;
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// Delete the marker; absent is fine.
///
/// # Errors
/// I/O.
pub fn remove(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    File::open(dir)?.sync_all()
}

/// F07 §4.3 step 2: the generation to roll back to, if any. The current
/// generation is not the known-good one, a good one exists, and no
/// automatic rollback was tried for the current generation yet (the
/// marker remembers it, across restarts).
#[must_use]
pub fn rollback_target(
    marker: Option<&Marker>,
    current: GenerationId,
    good: Option<GenerationId>,
) -> Option<GenerationId> {
    let good = good.filter(|g| *g != current)?;
    let tried = marker
        .and_then(|m| m.auto_rollback.as_ref())
        .is_some_and(|a| a.attempted_for == current.get());
    (!tried).then_some(good)
}

/// The current and known-good generations, as safe mode needs them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Generations {
    pub current: GenerationId,
    pub good: Option<GenerationId>,
}

/// What a rollback did (T08 §4.10, the fallback path; its verification,
/// T08 §4.8, includes `lisa.health`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolledBack {
    /// The generation the rollback wrote.
    pub generation: Option<GenerationId>,
    /// The checks that failed; empty when it verified.
    pub failed_checks: Vec<String>,
}

/// T08's rollback to a known-good generation, with its verification.
pub trait Rollback: Send + Sync + 'static {
    /// Whether this build can roll back at all. When it cannot, no attempt
    /// is made or recorded: the marker must not say a rollback was tried
    /// for a generation that a later build could still roll back from.
    fn available(&self) -> bool {
        true
    }

    /// Roll back to `to` and verify the result.
    ///
    /// # Errors
    /// The rollback could not be made.
    fn roll_back(&self, to: GenerationId) -> BoxFut<'_, Result<RolledBack, String>>;
}

/// Until T08-11's rollback is wired (#244): every automatic rollback is
/// refused, and safe mode stays, which is the safe side.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRollback;

impl Rollback for NoRollback {
    fn available(&self) -> bool {
        false
    }

    fn roll_back(&self, _to: GenerationId) -> BoxFut<'_, Result<RolledBack, String>> {
        Box::pin(async { Err("automatic rollback is not available in this build (T08-11)".into()) })
    }
}

/// How safe mode ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cleared {
    /// An operator restarted the service (`POST /v2/services/{name}/restart`).
    Restarted,
    /// The automatic rollback verified.
    RolledBack,
}

/// `GET /v2/health`'s `safe_mode` (F06 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthView {
    pub active: bool,
    pub since: Option<DateTime<Utc>>,
    pub service: Option<String>,
}

/// Safe mode for one kernel: the marker on disk and its state in memory
/// (health does no I/O, F06 §3.2).
#[derive(Clone)]
pub struct SafeMode {
    path: PathBuf,
    state: Arc<RwLock<OnDisk>>,
    audit: Arc<dyn ServiceAudit>,
}

impl std::fmt::Debug for SafeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SafeMode")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// What the start does about a marker it finds (F07 §4.3, last line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtStart {
    /// No marker.
    Normal,
    /// The automatic rollback recovered: no service is held.
    Recovered,
    /// Step 13 must not start these services. `None`: every critical
    /// service (the marker cannot be read).
    Held(Option<Vec<String>>),
}

impl SafeMode {
    /// Load the marker at `path` (`Paths::safe_mode_file`).
    #[must_use]
    pub fn load(path: PathBuf, audit: Arc<dyn ServiceAudit>) -> Self {
        let state = load(&path);
        Self {
            path,
            state: Arc::new(RwLock::new(state)),
            audit,
        }
    }

    fn state(&self) -> OnDisk {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, state: OnDisk) {
        *self.state.write().unwrap_or_else(PoisonError::into_inner) = state;
    }

    /// `GET /v2/health`'s view.
    #[must_use]
    pub fn health(&self) -> HealthView {
        match self.state() {
            OnDisk::Absent => HealthView {
                active: false,
                since: None,
                service: None,
            },
            OnDisk::Present(m) => HealthView {
                active: true,
                since: Some(m.entered_at),
                service: Some(m.service),
            },
            OnDisk::Unreadable(_) => HealthView {
                active: true,
                since: None,
                service: None,
            },
        }
    }

    #[must_use]
    pub fn active(&self) -> bool {
        self.state().active()
    }

    /// F07 §4.3 step 1–3 for `failure`. The marker is written before any
    /// rollback, so a crash during it still finds safe mode at the next
    /// start; its outcome is written into the marker.
    ///
    /// # Errors
    /// The marker could not be written or the record not audited (the
    /// caller logs it; the service stays `Failed` either way).
    pub async fn enter(
        &self,
        failure: &CriticalFailure,
        generations: Generations,
        rollback: &dyn Rollback,
        now: DateTime<Utc>,
    ) -> Result<bool, String> {
        // A rollback tried for this generation before is remembered.
        let earlier = match self.state() {
            OnDisk::Present(m) => m.auto_rollback,
            _ => None,
        }
        .filter(|a| a.attempted_for == generations.current.get());
        let mut marker = Marker {
            v: 1,
            entered_at: now,
            service: failure.service.clone(),
            reason: "crash_loop".into(),
            restarts: failure.restarts,
            window_seconds: failure.window_seconds,
            last_exit: failure
                .last_exit
                .clone()
                .map(|(code, signal)| MarkerExit { code, signal }),
            generation: Some(generations.current.get()),
            good: generations.good.map(GenerationId::get),
            auto_rollback: earlier,
        };
        self.persist(&marker)?;
        self.audit
            .record(
                "safe_mode.entered",
                &failure.service,
                json!({
                    "service": failure.service, "reason": marker.reason,
                    "restarts": failure.restarts, "window_seconds": failure.window_seconds,
                    "generation": marker.generation, "good": marker.good,
                    "rollback": rollback_target(Some(&marker), generations.current, generations.good)
                        .filter(|_| rollback.available())
                        .map(GenerationId::get),
                }),
            )
            .await?;
        self.try_rollback(&mut marker, generations, rollback).await
    }

    /// At the start (F07 §4.3, last line): with a marker, roll back if
    /// step 2 applies; otherwise hold the marked service.
    ///
    /// # Errors
    /// The marker could not be written or the record not audited.
    pub async fn at_start(
        &self,
        generations: Generations,
        rollback: &dyn Rollback,
    ) -> Result<AtStart, String> {
        match self.state() {
            OnDisk::Absent => Ok(AtStart::Normal),
            OnDisk::Unreadable(why) => {
                tracing::warn!(error = %why, "the safe-mode marker cannot be read: every critical service is held");
                Ok(AtStart::Held(None))
            }
            OnDisk::Present(mut marker) => {
                if self
                    .try_rollback(&mut marker, generations, rollback)
                    .await?
                {
                    Ok(AtStart::Recovered)
                } else {
                    Ok(AtStart::Held(Some(vec![marker.service])))
                }
            }
        }
    }

    /// Step 2: `true` when a rollback verified and safe mode is over.
    async fn try_rollback(
        &self,
        marker: &mut Marker,
        generations: Generations,
        rollback: &dyn Rollback,
    ) -> Result<bool, String> {
        let Some(to) = rollback_target(Some(marker), generations.current, generations.good)
            .filter(|_| rollback.available())
        else {
            return Ok(false);
        };
        // Recorded before it runs: a crash in it never makes it run twice.
        marker.auto_rollback = Some(AutoRollback {
            attempted_for: generations.current.get(),
            to: to.get(),
            generation: None,
            result: RollbackResult::Failed,
            failed_checks: vec!["interrupted".into()],
        });
        self.persist(marker)?;
        let outcome = rollback.roll_back(to).await;
        let attempt = marker.auto_rollback.as_mut().ok_or("no attempt recorded")?;
        match outcome {
            Ok(done) if done.failed_checks.is_empty() => {
                self.clear_as(&marker.service, Cleared::RolledBack).await?;
                Ok(true)
            }
            Ok(done) => {
                attempt.generation = done.generation.map(GenerationId::get);
                attempt.failed_checks = done.failed_checks;
                self.persist(marker)?;
                Ok(false)
            }
            Err(e) => {
                tracing::warn!(error = %e, "the automatic rollback was not made: staying in safe mode");
                attempt.failed_checks = vec![format!("rollback: {e}")];
                self.persist(marker)?;
                Ok(false)
            }
        }
    }

    fn persist(&self, marker: &Marker) -> Result<(), String> {
        write(&self.path, marker).map_err(|e| format!("cannot write the safe-mode marker: {e}"))?;
        self.set(OnDisk::Present(marker.clone()));
        Ok(())
    }

    /// An operator restarted `service`: safe mode ends if it was entered
    /// for it (or its marker cannot be read). `false` when there was
    /// nothing to clear.
    ///
    /// # Errors
    /// The marker could not be deleted or the record not audited.
    pub async fn clear(&self, service: &str) -> Result<bool, String> {
        let for_it = match self.state() {
            OnDisk::Absent => false,
            OnDisk::Present(m) => m.service == service,
            OnDisk::Unreadable(_) => true,
        };
        if for_it {
            self.clear_as(service, Cleared::Restarted).await?;
        }
        Ok(for_it)
    }

    async fn clear_as(&self, service: &str, how: Cleared) -> Result<(), String> {
        remove(&self.path).map_err(|e| format!("cannot delete the safe-mode marker: {e}"))?;
        self.set(OnDisk::Absent);
        self.audit
            .record(
                "safe_mode.cleared",
                service,
                json!({"service": service, "how": how}),
            )
            .await
    }
}

/// Enter safe mode for every critical failure the supervisor reports
/// (`Supervisor::critical_failures`), with the generations as they are
/// at that moment; failures are logged, the service stays `Failed`. Runs
/// until the supervisor is gone.
pub fn watch(
    safe_mode: SafeMode,
    mut critical: tokio::sync::broadcast::Receiver<CriticalFailure>,
    generations: Arc<dyn Fn() -> Generations + Send + Sync>,
    rollback: Arc<dyn Rollback>,
) -> tokio::task::JoinHandle<()> {
    use tokio::sync::broadcast::error::RecvError;
    tokio::spawn(async move {
        loop {
            let failure = match critical.recv().await {
                Ok(failure) => failure,
                Err(RecvError::Lagged(n)) => {
                    tracing::warn!(missed = n, "critical failures were missed");
                    continue;
                }
                Err(RecvError::Closed) => return,
            };
            if let Err(e) = safe_mode
                .enter(&failure, generations(), &*rollback, Utc::now())
                .await
            {
                tracing::error!(service = %failure.service, error = %e, "safe mode could not be entered");
            }
        }
    })
}
