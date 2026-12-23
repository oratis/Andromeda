//! Safe mode (F07 §3.3, §4.3, §5.1; T04-12).
//!
//! A critical service (LISA, or a generation's service with `critical =
//! true`) that reaches `Failed` in a crash loop puts the kernel in safe
//! mode:
//!
//! 1. `kernel/safe-mode` is written (0600, atomically), with
//!    `safe_mode.entered`, by the failing service's own task through
//!    [`Entry`] ([`crate::supervisor::OnCritical`]), before its
//!    `service.exited{safe_mode: true}` is audited. A second critical
//!    service that fails joins the same marker: it holds every one;
//! 2. if the current generation is not the known-good one, is not itself
//!    the rollback to it, a good one exists, and no automatic rollback was
//!    tried for this generation yet ([`rollback_target`]), the kernel
//!    rolls back to it and verifies the result ([`Rollback`], T08-11's
//!    `fallback_at_start` through [`crate::fallback::FallbackToGood`] at
//!    the start; the running kernel leaves it to the next start, with
//!    [`NoRollback`]). The marker is deleted (`safe_mode.cleared`,
//!    `how = "rolled_back"`) once `lisa.health` passes: by the rollback's
//!    own verification while the kernel runs, or at the start once step 13
//!    has started LISA again ([`SafeMode::lisa_ready`]);
//! 3. otherwise it stays: the services stay `Failed`, `GET /v2/health`
//!    says `safe_mode`, and at the next start they are held (step 13 does
//!    not start them) unless step 2 applies then.
//!
//! The marker survives restarts. Restarting a held service (`services
//! restart <name>`, [`SafeMode::clear`]) releases it, and the marker is
//! deleted with the last one; a verified rollback or `rescue
//! clear-safe-mode` (T10 §4.8, which only deletes the file) deletes it.
//!
//! A marker that exists but cannot be read counts as safe mode (fail
//! closed): every critical service is held, no rollback is decided on
//! facts the kernel cannot read, and only a critical service's restart
//! clears it.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};

use andromeda_core::GenerationId;
use andromeda_harness::store::{GenerationStore, Source, StoreError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::supervisor::{BoxFut, CriticalFailure, OnCritical, ServiceAudit};

/// `kernel/safe-mode` (F07 §5.1). Unknown fields make it unreadable, which
/// holds every critical service (fail closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Marker {
    pub v: u8,
    pub entered_at: DateTime<Utc>,
    /// The critical service whose failure entered safe mode; this and the
    /// fields after `services` describe that failure.
    pub service: String,
    /// Every critical service held, in the order they failed (#311 review
    /// minor 3). Absent in a marker of F07 §5.1's first shape: then
    /// `service` alone.
    #[serde(default)]
    pub services: Option<Vec<String>>,
    /// `crash_loop`.
    pub reason: String,
    pub restarts: usize,
    pub window_seconds: u64,
    pub last_exit: Option<MarkerExit>,
    /// The current generation when it was entered.
    pub generation: Option<u64>,
    pub good: Option<u64>,
    /// `None`: no rollback was tried (the current generation is the good
    /// one or the rollback to it, there is none, or this build cannot).
    pub auto_rollback: Option<AutoRollback>,
}

impl Marker {
    /// The services held, `service` first unless it was restarted since.
    #[must_use]
    pub fn held(&self) -> Vec<String> {
        match &self.services {
            Some(list) if !list.is_empty() => list.clone(),
            _ => vec![self.service.clone()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkerExit {
    pub code: Option<i32>,
    pub signal: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRollback {
    /// The generation it was tried for: never twice for the same one.
    pub attempted_for: u64,
    pub to: u64,
    /// The generation the rollback wrote, when it got that far.
    pub generation: Option<u64>,
    pub result: RollbackResult,
    pub failed_checks: Vec<String>,
    /// `needs_person`: why going back needs a person (T08-11's
    /// `NeedsPerson.why`, given as it is): the pending item the console and
    /// `andromeda doctor` show.
    #[serde(default)]
    pub why: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackResult {
    /// Written before the rollback runs: a crash during it still counts as
    /// the attempt for `attempted_for`. A start that finds it records the
    /// attempt as `failed` (`interrupted`).
    Started,
    /// Made, and its checks passed; `lisa.health` is still to pass (at the
    /// start: once step 13 has started LISA). The marker is deleted when it
    /// does ([`SafeMode::lisa_ready`]); a critical service that fails first
    /// makes it `failed`.
    RolledBack,
    /// The rollback or its verification failed, or T08 made none: F07 §4.3
    /// step 3, stay in safe mode.
    Failed,
    /// T08-11 answered that going back needs a person: nothing changed,
    /// and the marker says why.
    NeedsPerson,
}

/// What is on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnDisk {
    Absent,
    Present(Box<Marker>),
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
            Ok(m) if m.v == 1 => OnDisk::Present(Box::new(m)),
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
    write_bytes(
        path,
        &serde_json::to_vec(marker).map_err(std::io::Error::other)?,
    )
}

fn write_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(".safe-mode.{}.tmp", uuid::Uuid::new_v4()));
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

/// The current and known-good generations, as safe mode needs them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Generations {
    pub current: GenerationId,
    pub good: Option<GenerationId>,
    /// `current` was made by a rollback to this generation (its source,
    /// T08 §4.10).
    pub rolled_back_to: Option<GenerationId>,
}

impl Generations {
    /// As the store says now.
    ///
    /// # Errors
    /// The store's pointers or the current generation's metadata cannot be
    /// read, or there is no current generation.
    pub fn read(store: &GenerationStore) -> Result<Self, StoreError> {
        let pointers = store.pointers()?;
        let current = pointers
            .current
            .ok_or_else(|| StoreError::Invalid("no current generation".into()))?;
        let rolled_back_to = match store.meta(current)?.source {
            Source::Rollback { to } => Some(to),
            _ => None,
        };
        Ok(Self {
            current,
            good: pointers.good,
            rolled_back_to,
        })
    }
}

/// F07 §4.3 step 2: the generation to roll back to, if any. A good one
/// exists and is not current; current is not itself the rollback to it
/// (#311 review minor 2, as T08-11's `AlreadyFellBack`: a crash loop on
/// the rolled-back generation must not roll back again and again); and no
/// automatic rollback was tried for the current generation yet (the
/// marker remembers it, across restarts).
#[must_use]
pub fn rollback_target(marker: Option<&Marker>, generations: Generations) -> Option<GenerationId> {
    let current = generations.current;
    let good = generations.good.filter(|g| *g != current)?;
    if generations.rolled_back_to == Some(good) {
        return None;
    }
    let tried = marker
        .and_then(|m| m.auto_rollback.as_ref())
        .is_some_and(|a| a.attempted_for == current.get());
    (!tried).then_some(good)
}

/// What the marker said about automatic rollbacks before this attempt was
/// recorded: T08-11's `SafeMode` (#244) is built from it. The attempt
/// itself is written first (so a crash never makes it run twice) but is
/// not passed on, or T08-11 would answer `AlreadyFellBack` to it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Earlier {
    /// `auto_rollback.attempted_for`.
    pub attempted_for: Option<GenerationId>,
    /// `auto_rollback.result == "failed"`.
    pub failed: bool,
}

impl Earlier {
    fn of(marker: &Marker) -> Self {
        let attempt = marker.auto_rollback.as_ref();
        Self {
            attempted_for: attempt.and_then(|a| GenerationId::new(a.attempted_for).ok()),
            failed: attempt.is_some_and(|a| a.result == RollbackResult::Failed),
        }
    }
}

/// What T08-11 did (T08 §4.10's fallback, then T08 §4.8's verification).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `good` is current again as `generation`, and its verification
    /// passed. `lisa_health`: `lisa.health` was among the checks that
    /// passed (it runs only when LISA was restarted; never at the start).
    Verified {
        generation: GenerationId,
        lisa_health: bool,
    },
    /// `generation` was written, but its verification failed.
    Failed {
        generation: GenerationId,
        failed_checks: Vec<String>,
    },
    /// T08-11's `NeedsPerson`: a generation it would undo was proposed by
    /// a person, or the change back is not one the `system` may make
    /// unasked. Nothing changed; `why` is for that person.
    NeedsPerson { good: GenerationId, why: String },
    /// T08-11 made no change and needs no person (`AlreadyFellBack`,
    /// `CurrentIsGood`, `NoGood`).
    NotMade(String),
}

/// T08-11's rollback to a known-good generation, with its verification.
pub trait Rollback: Send + Sync + 'static {
    /// Whether this build can roll back at all. When it cannot, no attempt
    /// is made or recorded: the marker must not say a rollback was tried
    /// for a generation that a later build could still roll back from.
    fn available(&self) -> bool {
        true
    }

    /// Roll back to `to` and verify the result. `earlier` is what the
    /// marker said before this attempt (T08-11's `SafeMode`).
    ///
    /// # Errors
    /// The rollback could not be made.
    fn roll_back(&self, to: GenerationId, earlier: Earlier) -> BoxFut<'_, Result<Outcome, String>>;
}

/// No automatic rollback, and none recorded as tried: the running
/// kernel's (step 13), until T04-11 part 2's reload ports let it take a
/// new generation while it runs. The next start makes the rollback, before
/// step 9 ([`crate::fallback::FallbackToGood`]); safe mode stays until
/// then, which is the safe side.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRollback;

impl Rollback for NoRollback {
    fn available(&self) -> bool {
        false
    }

    fn roll_back(&self, _to: GenerationId, _: Earlier) -> BoxFut<'_, Result<Outcome, String>> {
        Box::pin(async { Err("this kernel does not roll back while it runs (T04-11)".into()) })
    }
}

/// How safe mode ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cleared {
    /// An operator restarted the last service it held (`POST
    /// /v2/services/{name}/restart`).
    Restarted,
    /// The automatic rollback verified, `lisa.health` included.
    RolledBack,
    /// The kernel settled after its own boot loop (F07 §4.1,
    /// `start_recovery`): served a while with no critical service failing.
    Settled,
}

/// `GET /v2/health`'s `safe_mode` (F06 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthView {
    pub active: bool,
    pub since: Option<DateTime<Utc>>,
    pub service: Option<String>,
    /// The pending item for a person (#244's decision, #336 review
    /// blocker): T08-11 answered that going back to `good` needs one.
    /// `None` otherwise.
    pub needs_person: Option<NeedsPersonView>,
}

/// A rollback that waits for a person: from `generation` (the one safe
/// mode tried to leave, `auto_rollback.attempted_for`) to `to` (`good`),
/// and T08-11's `why`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NeedsPersonView {
    pub generation: u64,
    pub to: u64,
    pub why: Option<String>,
}

impl HealthView {
    /// Without a pending item whose rollback has been made: `to` is
    /// current already (`rescue rollback --to <good>` without
    /// `clear-safe-mode`; #336 re-review). Safe mode stays until the marker
    /// is cleared, but nobody is told to roll back again.
    #[must_use]
    pub fn as_of(mut self, current: GenerationId) -> Self {
        if self
            .needs_person
            .as_ref()
            .is_some_and(|p| p.to == current.get())
        {
            self.needs_person = None;
        }
        self
    }

    /// What `viewer` and `tool` see: an allowlist, copied field by field
    /// (the coordinator's rule for what viewer reads, #266; #336
    /// re-review). T08-11's `why` is never copied: it is free text, an
    /// error may carry a path, and F06 §3.7 gives `viewer` no reasons.
    #[must_use]
    pub fn for_viewer(&self) -> ViewerHealth {
        ViewerHealth {
            active: self.active,
            since: self.since,
            service: self.service.clone(),
            needs_person: self.needs_person.as_ref().map(|p| ViewerNeedsPerson {
                generation: p.generation,
                to: p.to,
                why: (),
            }),
        }
    }
}

/// [`HealthView`] for `viewer` and `tool` ([`HealthView::for_viewer`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ViewerHealth {
    pub active: bool,
    pub since: Option<DateTime<Utc>>,
    pub service: Option<String>,
    pub needs_person: Option<ViewerNeedsPerson>,
}

/// [`NeedsPersonView`] without the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ViewerNeedsPerson {
    pub generation: u64,
    pub to: u64,
    /// Always `null`: the key stays, so the shape is the one the others see.
    pub why: (),
}

/// What the start does about a marker it finds (F07 §4.3, last line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtStart {
    /// No marker.
    Normal,
    /// The automatic rollback was made: no service is held. The marker
    /// stays until LISA is ready ([`SafeMode::lisa_ready`]).
    Recovered,
    /// Step 13 must not start these services: every one the marker holds.
    /// `None`: every critical service (the marker cannot be read).
    Held(Option<Vec<String>>),
}

/// Safe mode for one kernel: the marker on disk and its state in memory
/// (health does no I/O, F06 §3.2).
#[derive(Clone)]
pub struct SafeMode {
    path: PathBuf,
    /// Every change of the marker is made under this lock, file and memory
    /// together; it is never held across an `.await`. Memory changes even
    /// when the file cannot be written, so health never shows less than
    /// what happened (#311 review minor 4).
    state: Arc<StdMutex<OnDisk>>,
    /// Serializes the rollback (step 2), the start's decision, `clear` and
    /// `lisa_ready` (#311 review minor 5): a restart during a rollback
    /// waits for it, rather than being undone by its last write. Step 1
    /// does not wait for it.
    ops: Arc<tokio::sync::Mutex<()>>,
    audit: Arc<dyn ServiceAudit>,
}

impl std::fmt::Debug for SafeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SafeMode")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// What step 2 did.
enum Step {
    /// No rollback applies.
    NotTried,
    /// The marker is gone: safe mode is over.
    Ended,
    /// Made; the marker waits for `lisa.health`.
    AwaitingHealth,
    /// Tried; safe mode stays.
    Stayed,
}

impl SafeMode {
    /// Load the marker at `path` (`Paths::safe_mode_file`).
    #[must_use]
    pub fn load(path: PathBuf, audit: Arc<dyn ServiceAudit>) -> Self {
        let state = load(&path);
        Self {
            path,
            state: Arc::new(StdMutex::new(state)),
            ops: Arc::new(tokio::sync::Mutex::new(())),
            audit,
        }
    }

    fn lock(&self) -> MutexGuard<'_, OnDisk> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn state(&self) -> OnDisk {
        self.lock().clone()
    }

    /// `GET /v2/health`'s view.
    #[must_use]
    pub fn health(&self) -> HealthView {
        match self.state() {
            OnDisk::Absent => HealthView {
                active: false,
                since: None,
                service: None,
                needs_person: None,
            },
            OnDisk::Present(m) => HealthView {
                active: true,
                since: Some(m.entered_at),
                service: m.held().into_iter().next(),
                needs_person: m
                    .auto_rollback
                    .as_ref()
                    .filter(|a| a.result == RollbackResult::NeedsPerson)
                    .map(|a| NeedsPersonView {
                        generation: a.attempted_for,
                        to: a.to,
                        why: a.why.clone(),
                    }),
            },
            OnDisk::Unreadable(_) => HealthView {
                active: true,
                since: None,
                service: None,
                needs_person: None,
            },
        }
    }

    #[must_use]
    pub fn active(&self) -> bool {
        self.state().active()
    }

    /// The marker as it is now (`None` when there is none or it cannot be
    /// read). With `auto_rollback.result = "needs_person"` it is the
    /// pending item for a person: `to` and `why`.
    #[must_use]
    pub fn marker(&self) -> Option<Marker> {
        match self.state() {
            OnDisk::Present(m) => Some(*m),
            _ => None,
        }
    }

    /// F07 §4.3 steps 1–3 for `failure`, in one go: [`Self::mark`], then
    /// [`Self::roll_back`]. `true` when safe mode is over.
    ///
    /// # Errors
    /// The marker could not be written or a record not audited (the caller
    /// logs it; the service stays `Failed` either way).
    pub async fn enter(
        &self,
        failure: &CriticalFailure,
        generations: Generations,
        rollback: &dyn Rollback,
        now: DateTime<Utc>,
    ) -> Result<bool, String> {
        self.mark(failure, generations, rollback, now).await?;
        self.roll_back(|| generations, rollback).await
    }

    /// Step 1: the marker holds `failure.service` (written first, so a
    /// crash at any later point still finds safe mode at the next start),
    /// and `safe_mode.entered` is audited, with the rollback step 2 will
    /// try (`rollback`: none when this build cannot). A marker that cannot be read is
    /// left as it is: it already holds every critical service. A rollback
    /// that was waiting for `lisa.health` did not recover: it is `failed`.
    ///
    /// # Errors
    /// The marker could not be written (safe mode is active in memory all
    /// the same) or the record not audited.
    pub async fn mark(
        &self,
        failure: &CriticalFailure,
        generations: Generations,
        rollback: &dyn Rollback,
        now: DateTime<Utc>,
    ) -> Result<(), String> {
        let (written, target) = {
            let mut state = self.lock();
            let marker = match &*state {
                OnDisk::Unreadable(_) => None,
                OnDisk::Absent => Some(Marker {
                    v: 1,
                    entered_at: now,
                    service: failure.service.clone(),
                    services: Some(vec![failure.service.clone()]),
                    reason: "crash_loop".into(),
                    restarts: failure.restarts,
                    window_seconds: failure.window_seconds,
                    last_exit: failure
                        .last_exit
                        .clone()
                        .map(|(code, signal)| MarkerExit { code, signal }),
                    generation: Some(generations.current.get()),
                    good: generations.good.map(GenerationId::get),
                    auto_rollback: None,
                }),
                OnDisk::Present(m) => {
                    let mut m = (**m).clone();
                    let mut held = m.held();
                    if !held.contains(&failure.service) {
                        held.push(failure.service.clone());
                    }
                    m.services = Some(held);
                    if let Some(attempt) = &mut m.auto_rollback
                        && attempt.result == RollbackResult::RolledBack
                    {
                        attempt.result = RollbackResult::Failed;
                        attempt.failed_checks = vec![format!("{}.crash_loop", failure.service)];
                    }
                    Some(m)
                }
            };
            let target = match &marker {
                Some(m) => rollback_target(Some(m), generations).filter(|_| rollback.available()),
                None => None,
            };
            let written = match marker {
                Some(m) => {
                    let written = write(&self.path, &m);
                    *state = OnDisk::Present(Box::new(m));
                    written.map_err(|e| format!("cannot write the safe-mode marker: {e}"))
                }
                None => Ok(()),
            };
            (written, target)
        };
        let audited = self
            .audit
            .record(
                "safe_mode.entered",
                &failure.service,
                json!({
                    "service": failure.service, "reason": "crash_loop",
                    "restarts": failure.restarts, "window_seconds": failure.window_seconds,
                    "generation": generations.current.get(),
                    "good": generations.good.map(GenerationId::get),
                    "rollback": target.map(GenerationId::get),
                }),
            )
            .await;
        written.and(audited)
    }

    /// Step 2 while the kernel runs, with the generations as they are once
    /// no other rollback, `clear` or `lisa_ready` is under way. `true` when
    /// safe mode is over (a verification that included `lisa.health`).
    ///
    /// # Errors
    /// The marker could not be written or a record not audited.
    pub async fn roll_back(
        &self,
        generations: impl FnOnce() -> Generations + Send,
        rollback: &dyn Rollback,
    ) -> Result<bool, String> {
        let _ops = self.ops.lock().await;
        let step = self.try_rollback(generations(), rollback, false).await?;
        Ok(matches!(step, Step::Ended))
    }

    /// At the start (F07 §4.3, last line), after step 8 and before step 9:
    /// with a marker, roll back if step 2 applies; otherwise hold every
    /// service it holds. A rollback made is not the end of safe mode yet:
    /// LISA has not run, so `lisa.health` cannot have passed; the marker
    /// stays until step 13 calls [`Self::lisa_ready`].
    ///
    /// # Errors
    /// The marker could not be written or a record not audited.
    pub async fn at_start(
        &self,
        generations: Generations,
        rollback: &dyn Rollback,
    ) -> Result<AtStart, String> {
        let _ops = self.ops.lock().await;
        let marker = match self.state() {
            OnDisk::Absent => return Ok(AtStart::Normal),
            OnDisk::Unreadable(why) => {
                tracing::warn!(error = %why, "the safe-mode marker cannot be read: every critical service is held");
                return Ok(AtStart::Held(None));
            }
            OnDisk::Present(marker) => marker,
        };
        match marker
            .auto_rollback
            .as_ref()
            .map(|a| (a.result, a.generation))
        {
            // Made before this start and still waiting for LISA.
            Some((RollbackResult::RolledBack, Some(made))) if made == generations.current.get() => {
                return Ok(AtStart::Recovered);
            }
            // The kernel stopped while it ran: it counts, and it did not help.
            Some((RollbackResult::Started, _)) => {
                self.update(|m| {
                    if let Some(a) = &mut m.auto_rollback {
                        a.result = RollbackResult::Failed;
                        a.failed_checks = vec!["interrupted".into()];
                    }
                })?;
            }
            _ => {}
        }
        Ok(
            match self.try_rollback(generations, rollback, true).await? {
                Step::Ended | Step::AwaitingHealth => AtStart::Recovered,
                Step::NotTried | Step::Stayed => AtStart::Held(Some(
                    self.marker().map_or_else(|| marker.held(), |m| m.held()),
                )),
            },
        )
    }

    /// Step 2, with `ops` held. The attempt is written into the marker
    /// before the rollback runs; the outcome is written into the marker as
    /// it is then (another service may have joined it meanwhile).
    async fn try_rollback(
        &self,
        generations: Generations,
        rollback: &dyn Rollback,
        at_start: bool,
    ) -> Result<Step, String> {
        let (to, earlier) = {
            let mut state = self.lock();
            let OnDisk::Present(marker) = &*state else {
                return Ok(Step::NotTried);
            };
            let Some(to) =
                rollback_target(Some(marker), generations).filter(|_| rollback.available())
            else {
                return Ok(Step::NotTried);
            };
            let earlier = Earlier::of(marker);
            let mut marker = (**marker).clone();
            marker.auto_rollback = Some(AutoRollback {
                attempted_for: generations.current.get(),
                to: to.get(),
                generation: None,
                result: RollbackResult::Started,
                failed_checks: Vec::new(),
                why: None,
            });
            // An attempt that cannot be recorded is not made.
            write(&self.path, &marker)
                .map_err(|e| format!("cannot write the safe-mode marker: {e}"))?;
            *state = OnDisk::Present(Box::new(marker));
            (to, earlier)
        };
        let outcome = rollback.roll_back(to, earlier).await;
        let finish = |result, generation: Option<GenerationId>, failed_checks, why| {
            move |m: &mut Marker| {
                if let Some(a) = &mut m.auto_rollback {
                    a.result = result;
                    a.generation = generation.map(GenerationId::get);
                    a.failed_checks = failed_checks;
                    a.why = why;
                }
            }
        };
        match outcome {
            Ok(Outcome::Verified {
                generation,
                lisa_health,
            }) => {
                if lisa_health && !at_start {
                    self.delete_if(Cleared::RolledBack, |m| Some(m.service.clone()))
                        .await?;
                    return Ok(Step::Ended);
                }
                self.update(finish(
                    RollbackResult::RolledBack,
                    Some(generation),
                    Vec::new(),
                    None,
                ))?;
                Ok(Step::AwaitingHealth)
            }
            Ok(Outcome::Failed {
                generation,
                failed_checks,
            }) => {
                self.update(finish(
                    RollbackResult::Failed,
                    Some(generation),
                    failed_checks,
                    None,
                ))?;
                Ok(Step::Stayed)
            }
            Ok(Outcome::NeedsPerson { good, why }) => {
                tracing::warn!(%good, why = %why, "going back to the good generation needs a person: staying in safe mode");
                self.update(|m| {
                    if let Some(a) = &mut m.auto_rollback {
                        a.result = RollbackResult::NeedsPerson;
                        a.to = good.get();
                        a.why = Some(why);
                    }
                })?;
                Ok(Step::Stayed)
            }
            Ok(Outcome::NotMade(why)) | Err(why) => {
                tracing::warn!(error = %why, "the automatic rollback was not made: staying in safe mode");
                self.update(finish(
                    RollbackResult::Failed,
                    None,
                    vec![format!("rollback: {why}")],
                    None,
                ))?;
                Ok(Step::Stayed)
            }
        }
    }

    /// Change the marker as it is now and write it (memory even when the
    /// file cannot be written). Nothing to change without a marker.
    fn update(&self, change: impl FnOnce(&mut Marker)) -> Result<(), String> {
        let mut state = self.lock();
        let OnDisk::Present(marker) = &*state else {
            return Ok(());
        };
        let mut marker = (**marker).clone();
        change(&mut marker);
        let written = write(&self.path, &marker);
        *state = OnDisk::Present(Box::new(marker));
        written.map_err(|e| format!("cannot write the safe-mode marker: {e}"))
    }

    /// LISA is ready (`lisa.health` passed): step 13 calls this once the
    /// supervisor reports `lisa` `Ready`. A marker whose rollback was
    /// waiting for it (`rolled_back`) is deleted, with
    /// `safe_mode.cleared{how: "rolled_back"}` (F07 §4.3 step 2). `false`:
    /// nothing was waiting for it.
    ///
    /// # Errors
    /// The marker could not be deleted or the record not audited.
    pub async fn lisa_ready(&self) -> Result<bool, String> {
        let _ops = self.ops.lock().await;
        self.delete_if(Cleared::RolledBack, |m| {
            m.auto_rollback
                .as_ref()
                .is_some_and(|a| a.result == RollbackResult::RolledBack)
                .then(|| m.service.clone())
        })
        .await
    }

    /// An operator restarted `service` (`critical`: as its manifest says).
    /// A service the marker holds is released, and the marker is deleted
    /// with the last one (`safe_mode.cleared{how: "restarted"}`). A marker
    /// that cannot be read is deleted only by a critical service's restart
    /// (#311 review minor 6). `false` when this restart released nothing:
    /// answered at once, without waiting for a rollback, since that never
    /// adds a service.
    ///
    /// # Errors
    /// The marker could not be written or deleted, or the record not
    /// audited: `service` is held as before, so it must not be started,
    /// and this can be asked again.
    pub async fn clear(&self, service: &str, critical: bool) -> Result<bool, String> {
        let held = match &*self.lock() {
            OnDisk::Absent => false,
            OnDisk::Unreadable(_) => critical,
            OnDisk::Present(m) => m.held().iter().any(|s| s == service),
        };
        if !held {
            return Ok(false);
        }
        self.release(service, critical, Cleared::Restarted).await
    }

    /// The kernel settled after its boot loop (`start_recovery`, F07
    /// §4.1): `service` (`andromedad`) is released as [`Self::clear`]
    /// does, audited `safe_mode.cleared{how: "settled"}`. Three markers
    /// stay: one whose automatic rollback is made but still waits for
    /// `lisa.health`, left to [`Self::lisa_ready`] (F07 §4.3 step 2); one
    /// whose fallback needs a person: its pending item must not vanish
    /// while the generation that looped stays current (#244, #345 review);
    /// and one whose fallback wrote a generation that then failed its
    /// checks or was interrupted (F07 §4.3 step 3, stay in safe mode). One
    /// with no attempt (a build that cannot roll back) or a fallback that
    /// wrote nothing (`NotMade`) is released. `false` when nothing was.
    ///
    /// # Errors
    /// As [`Self::clear`].
    pub async fn settled(&self, service: &str) -> Result<bool, String> {
        let waiting = matches!(
            self.marker().and_then(|m| m.auto_rollback),
            Some(
                AutoRollback {
                    result: RollbackResult::RolledBack | RollbackResult::NeedsPerson,
                    ..
                } | AutoRollback {
                    result: RollbackResult::Failed,
                    generation: Some(_),
                    ..
                }
            )
        );
        if waiting {
            return Ok(false);
        }
        self.release(service, false, Cleared::Settled).await
    }

    async fn release(&self, service: &str, critical: bool, how: Cleared) -> Result<bool, String> {
        let _ops = self.ops.lock().await;
        // Decided and done on the marker as it is under the lock: a failure
        // recorded meanwhile (step 1 does not wait for `ops`) is never
        // deleted with it.
        let held_before = {
            let mut state = self.lock();
            let before = state.clone();
            match &*state {
                OnDisk::Absent => return Ok(false),
                OnDisk::Unreadable(_) if !critical => return Ok(false),
                OnDisk::Unreadable(_) => self.remove_locked(&mut state)?,
                OnDisk::Present(m) => {
                    let mut held = m.held();
                    let Some(i) = held.iter().position(|s| s == service) else {
                        return Ok(false);
                    };
                    held.remove(i);
                    if !held.is_empty() {
                        // Safe mode stays for the others; the restart
                        // itself is the supervisor's `service.restarted`.
                        // Memory follows the file here, as it does for a
                        // deletion: one that could not be written still
                        // holds `service` at the next start.
                        let mut m = (**m).clone();
                        m.services = Some(held);
                        write(&self.path, &m)
                            .map_err(|e| format!("cannot write the safe-mode marker: {e}"))?;
                        *state = OnDisk::Present(Box::new(m));
                        return Ok(true);
                    }
                    self.remove_locked(&mut state)?;
                }
            }
            before
        };
        if let Err(e) = self.cleared(service, how).await {
            self.put_back(held_before);
            return Err(e);
        }
        Ok(true)
    }

    /// Undo a deletion that could not be audited (`ops` held throughout):
    /// safe mode does not end without its record. A failure recorded
    /// meanwhile joins what was held, as in [`Self::mark`].
    fn put_back(&self, deleted: OnDisk) {
        let mut state = self.lock();
        let (back, written) = match (&*state, deleted) {
            (OnDisk::Absent, OnDisk::Present(m)) => {
                let written = write(&self.path, &m);
                (OnDisk::Present(m), written)
            }
            (OnDisk::Present(new), OnDisk::Present(mut m)) => {
                let mut held = m.held();
                for service in new.held() {
                    if !held.contains(&service) {
                        held.push(service);
                    }
                }
                m.services = Some(held);
                let written = write(&self.path, &m);
                (OnDisk::Present(m), written)
            }
            // An empty file is what it was: a marker that cannot be read.
            (OnDisk::Absent, unreadable) => (unreadable, write_bytes(&self.path, b"")),
            _ => return,
        };
        if let Err(error) = written {
            tracing::error!(%error, "the safe-mode marker could not be put back: safe mode stays only until the next start");
        }
        *state = back;
    }

    /// Delete the marker when `which` names a service for it as it is now
    /// (checked under the state lock, so a failure recorded meanwhile
    /// decides too), then audit how. `false` when it did not.
    async fn delete_if(
        &self,
        how: Cleared,
        which: impl FnOnce(&Marker) -> Option<String>,
    ) -> Result<bool, String> {
        let service = {
            let mut state = self.lock();
            let OnDisk::Present(m) = &*state else {
                return Ok(false);
            };
            let Some(service) = which(m) else {
                return Ok(false);
            };
            self.remove_locked(&mut state)?;
            service
        };
        self.cleared(&service, how).await?;
        Ok(true)
    }

    /// Delete the file, then forget it. When it cannot be deleted, memory
    /// stays as it is: safe mode stays.
    fn remove_locked(&self, state: &mut OnDisk) -> Result<(), String> {
        remove(&self.path).map_err(|e| format!("cannot delete the safe-mode marker: {e}"))?;
        *state = OnDisk::Absent;
        Ok(())
    }

    async fn cleared(&self, service: &str, how: Cleared) -> Result<(), String> {
        self.audit
            .record(
                "safe_mode.cleared",
                service,
                json!({"service": service, "how": how}),
            )
            .await
    }
}

/// Safe mode's part in the supervisor (`Supervisor::start`'s
/// `on_critical`): a critical service that reaches `Failed` runs step 1 in
/// its own task, before its failing `service.exited` is audited, so the
/// marker exists before the record that says so and no failure is lost
/// to a full or unheard channel (#311 review minor 4). Step 2 runs in a
/// task of its own: a rollback restarts services through the supervisor
/// (T08 §4.8's reload), which must never wait on the failing service's
/// task.
pub struct Entry {
    safe_mode: SafeMode,
    generations: Arc<dyn Fn() -> Generations + Send + Sync>,
    rollback: Arc<dyn Rollback>,
}

impl Entry {
    /// `generations` gives them as the store says at that moment
    /// ([`Generations::read`]).
    #[must_use]
    pub fn new(
        safe_mode: SafeMode,
        generations: Arc<dyn Fn() -> Generations + Send + Sync>,
        rollback: Arc<dyn Rollback>,
    ) -> Self {
        Self {
            safe_mode,
            generations,
            rollback,
        }
    }
}

impl OnCritical for Entry {
    fn failed(&self, failure: CriticalFailure) -> BoxFut<'_, ()> {
        Box::pin(async move {
            let generations = (self.generations)();
            let marked = self
                .safe_mode
                .mark(&failure, generations, &*self.rollback, Utc::now())
                .await;
            if let Err(e) = marked {
                tracing::error!(service = %failure.service, error = %e, "safe mode could not be recorded");
            }
            let safe_mode = self.safe_mode.clone();
            let generations = Arc::clone(&self.generations);
            let rollback = Arc::clone(&self.rollback);
            tokio::spawn(async move {
                if let Err(e) = safe_mode.roll_back(|| generations(), &*rollback).await {
                    tracing::error!(error = %e, "the automatic rollback could not be recorded");
                }
            });
        })
    }
}
