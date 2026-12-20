//! Safe mode's rollback at the start (F07 §4.3 step 2, T04-12) over
//! T08-11's fallback (#244: `andromeda_harness::apply::fallback_at_start`).
//!
//! [`FallbackToGood`] is the [`Rollback`] the start's decision uses
//! (`boot::boot`, after step 8 and before step 9, so steps 9–14 run the
//! generation it makes):
//! - First, before anything is written: would the start take `good`? Its
//!   overlay on the factory layer installed now (what the fallback would
//!   make) is materialized and checked as steps 8–10 check the current
//!   generation (`boot::startable`). If not, nothing is made (`NotMade`,
//!   with the reason): every start would fail at step 9 on it.
//! - T08-11 decides for itself (T08 §4.10), with what the marker said
//!   before this attempt ([`Earlier`], its `SafeMode`): `good` exists and
//!   is not current, current is not marked good, no fallback was made for
//!   current nor failed, current is not itself the fallback to `good`,
//!   every generation it undoes was the harness's or the system's, and the
//!   gate lets the system make the change back unasked.
//! - It is synchronous and holds `generations/.lock`: it runs on a
//!   blocking thread.
//! - `drift_pending` (LISA wrote tracked content no scan has handled):
//!   the drift scan runs first (T08-13's `scan`). The skill text LISA wrote
//!   (free drift) is taken in as T08-13's `adopt` does, as tainted (nobody
//!   can tell here which sessions ran meanwhile; the review flag puts it
//!   before a person), then T08-11 is asked once more. Other drift is not
//!   reverted here: if it is on the way, the rollback is not made, and the
//!   start's P4 (T11) or a person handles it.
//! - A rollback made is audited (`generation.rolled_back`) before its
//!   journal is acknowledged; when the record cannot be written the
//!   journal stays, and the rollback has happened all the same. Only
//!   T08-8's recovery at the start can then write the record and remove
//!   the journal, and this build does not run it yet (step 8's pending
//!   part): one of the preconditions for a gate that allows (T04 §4.6).
//!   Nothing runs yet, so of T08 §4.8 step 9's checks only `lisa.health`
//!   is left after the check above, and step 13 gives it once LISA is
//!   ready (`SafeMode::lisa_ready`). So it answers `Verified {
//!   lisa_health: false }`; the marker stays until then.
//! - `NeedsPerson` is passed on with its `why`; `AlreadyFellBack`, `NoGood`
//!   and `CurrentIsGood` are `NotMade`.
//!
//! The running kernel does not roll back (step 13 gives the supervisor
//! `NoRollback`): until T04-11 part 2's reload ports it cannot take a new
//! generation's rules, services and schedules while it runs, and a
//! rollback under it would leave it enforcing the generation it left. No
//! attempt is recorded, so the next start makes it, before step 9.
//!
//! The gate is T08-11's seam (T08 §4.10): V5–V12 on the change back, then
//! T02's judgement of a change of the system's. Neither is wired in this
//! build (the daemon's V5–V12 ports come with T08-7 part 2), so production
//! uses [`AskFirst`]: every fallback T08-11 would make needs a person,
//! with T08-11's `why` (shown in `/v2/health`'s `safe_mode.needs_person`),
//! and the marker holds the services until then. That answer is recorded
//! as the attempt for the generation, though T02 was never asked: fail
//! safe, but a build with a real gate will not try that generation again.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::Arc;

use andromeda_core::{GenerationId, Paths, Principal};
use andromeda_harness::apply::{
    self, Adopted, Applied, ApplyError, ApplyLayout, Fallback, FallbackGate, Groups, SafeMode,
    fallback_at_start,
};
use andromeda_harness::change::Proposal;
use andromeda_harness::store::{GenerationStore, Source};
use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use chrono::Utc;
use serde_json::json;

use crate::safe_mode::{Earlier, Outcome, Rollback};
use crate::supervisor::BoxFut;

/// T08-11's gate, shared with the blocking thread the fallback runs on.
pub type Gate = Arc<dyn FallbackGate + Send + Sync>;

/// Skill text taken in before a fallback counts as tainted (T08 §4.9: a
/// tainted harness session at any time since the last scan without free
/// drift). Which sessions ran cannot be told here, so the review flag is
/// set and only a person clears it.
const ADOPTED_TAINTED: bool = crate::drift::ADOPTED_TAINTED;

/// Production's gate: the system never makes the change back unasked.
/// It stays until the daemon can run V5–V12 on it and ask T02 about a
/// change of the system's (T08 §4.10; the ports come with T08-7 part 2).
/// Anything but an outright allow is a no, so no fallback is made on
/// checks that did not run.
#[derive(Debug, Clone, Copy, Default)]
pub struct AskFirst;

impl FallbackGate for AskFirst {
    fn auto_allowed(&self, _: &mut Proposal) -> bool {
        false
    }
}

/// Safe mode's rollback at the start over T08-11 (see the module
/// documentation).
pub struct FallbackToGood {
    paths: Paths,
    audit: AuditLog,
    gate: Gate,
}

impl std::fmt::Debug for FallbackToGood {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FallbackToGood")
            .field("home", &self.paths.home())
            .finish_non_exhaustive()
    }
}

impl FallbackToGood {
    /// Over the volume at `paths`, recording into `audit`.
    #[must_use]
    pub fn new(paths: Paths, audit: AuditLog, gate: Gate) -> Self {
        Self { paths, audit, gate }
    }

    /// Run `job` on a blocking thread with the volume opened.
    async fn blocking<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Volume) -> T + Send + 'static,
    ) -> Result<T, String> {
        let paths = self.paths.clone();
        tokio::task::spawn_blocking(move || Volume::open(&paths).map(|volume| job(&volume)))
            .await
            .map_err(|e| format!("the fallback's thread: {e}"))?
    }

    /// T08-11, once: what it made, and where a rollback went.
    async fn fallback(&self, earlier: Earlier) -> Result<Result<Made, ApplyError>, String> {
        let gate = Arc::clone(&self.gate);
        let safe_mode = SafeMode {
            attempted_for: earlier.attempted_for,
            failed: earlier.failed,
        };
        self.blocking(move |v| {
            let made =
                fallback_at_start(&v.store, &v.layout, Some(&safe_mode), Utc::now(), &*gate)?;
            Ok(match made {
                Fallback::RolledBack(applied) => {
                    // T08-11 reads `good` itself, under its lock: the record
                    // names the generation it went back to.
                    let to = match v.store.meta(applied.generation)?.source {
                        Source::Rollback { to } => Some(to),
                        _ => None,
                    };
                    Made::RolledBack(applied, to)
                }
                other => Made::Not(other),
            })
        })
        .await
    }

    async fn roll_back_now(&self, to: GenerationId, earlier: Earlier) -> Result<Outcome, String> {
        // Before anything is written: a `good` the start would refuse is not
        // gone back to (#336 review minor 1). Steps 8–10 would stop every
        // start on it, and `unusable_generation_fix` would point at the
        // generation that is already current.
        let paths = self.paths.clone();
        if let Err(why) = self.blocking(move |v| startable(v, &paths, to)).await?? {
            return Ok(Outcome::NotMade(format!(
                "generation {to} would not start with this image: {why}"
            )));
        }
        let made = match self.fallback(earlier).await? {
            Err(err) if err.code() == "drift_pending" => {
                tracing::warn!(error = %err, "the fallback found LISA's writes unscanned: the drift scan runs first");
                self.adopt_drift().await?;
                self.fallback(earlier).await?
            }
            made => made,
        };
        let made = match made {
            // Another activation moved `current` after T08-11 decided about
            // the one it read: nothing was made, and no decision is made
            // about the new one, which is not the one that crash-looped.
            Err(ApplyError::GenerationConflict { base, current }) => {
                return Ok(Outcome::NotMade(format!(
                    "current moved from generation {base} to {} while the fallback decided: \
                     nothing made",
                    current.map_or_else(|| "none".to_owned(), |g| g.to_string())
                )));
            }
            made => made.map_err(|e| format!("{}: {e}", e.code()))?,
        };
        Ok(match made {
            Made::RolledBack(applied, to) => {
                self.made(&applied, to).await;
                Outcome::Verified {
                    generation: applied.generation,
                    lisa_health: false,
                }
            }
            Made::Not(Fallback::NeedsPerson { good, why }) => Outcome::NeedsPerson { good, why },
            Made::Not(Fallback::AlreadyFellBack) => Outcome::NotMade(
                "T08-11: a fallback was made for the current generation already, or it failed, \
                 or the current generation is the fallback to good"
                    .into(),
            ),
            Made::Not(Fallback::NoGood) => {
                Outcome::NotMade("T08-11: no other generation is marked good".into())
            }
            Made::Not(Fallback::CurrentIsGood) => {
                Outcome::NotMade("T08-11: the current generation is marked good".into())
            }
            Made::Not(other) => Outcome::NotMade(format!("T08-11: {other:?}")),
        })
    }

    /// Audit the rollback (`generation.rolled_back`), then acknowledge its
    /// journal. It has happened whatever the log says: a record that cannot
    /// be written leaves the journal for a recovery, and is logged.
    async fn made(&self, applied: &Applied, to: Option<GenerationId>) {
        let mut event = AuditEvent::new(
            "generation.rolled_back",
            Principal::Kernel,
            format!(
                "generation {} is generation {} again (safe mode)",
                applied.generation,
                to.map_or_else(|| "good".into(), |g| g.to_string())
            ),
        );
        event.generation = Some(applied.generation);
        event.change = Some(applied.change);
        event.data = json!({
            "generation": applied.generation,
            "previous": applied.previous,
            "to": to,
            "proposer": "system",
            "reason": "safe_mode",
            "warnings": applied.warnings,
        });
        if let Err(error) = self.audit.append(event, Durability::Sync, Utc::now()).await {
            tracing::error!(%error, generation = %applied.generation, "the fallback is made but could not be audited: its journal stays");
            return;
        }
        let change = applied.change;
        let acknowledged = self
            .blocking(move |v| apply::acknowledge(&v.layout, &change).map_err(|e| e.to_string()))
            .await
            .and_then(|r| r);
        if let Err(error) = acknowledged {
            tracing::error!(%error, generation = %applied.generation, "the fallback's journal could not be removed");
        }
    }

    /// T08-13 before T08-11 tries again: scan, and take in the skill text
    /// LISA wrote (free drift), as tainted. `drift.adopted` is written
    /// before the adoption's journal is acknowledged; when it cannot be,
    /// the journal stays and the fallback is not tried again.
    async fn adopt_drift(&self) -> Result<(), String> {
        let adopted = self
            .blocking(|v| -> Result<Option<Adopted>, String> {
                let drift =
                    apply::scan(&v.store, &v.layout).map_err(|e| format!("drift scan: {e}"))?;
                if drift.free.is_empty() {
                    return Ok(None);
                }
                apply::adopt(
                    &v.store,
                    &v.layout,
                    &drift.free,
                    ADOPTED_TAINTED,
                    Utc::now(),
                )
                .map_err(|e| format!("adopting LISA's skill text: {e}"))
            })
            .await??;
        let Some(adopted) = adopted else {
            return Ok(());
        };
        // The same record as step 8's and the drift scan's (T04-11).
        self.audit
            .append(
                crate::drift::adopted_event(&adopted, ADOPTED_TAINTED),
                Durability::Sync,
                Utc::now(),
            )
            .await
            .map_err(|e| format!("drift.adopted could not be audited: {e}"))?;
        let change = adopted.applied.change;
        self.blocking(move |v| apply::acknowledge(&v.layout, &change).map_err(|e| e.to_string()))
            .await?
    }
}

impl Rollback for FallbackToGood {
    /// `to` is safe mode's target, the store's `good` read under the same
    /// lock; it is what the start is checked against. T08-11 reads `good`
    /// again itself and the outcome names what it made.
    fn roll_back(&self, to: GenerationId, earlier: Earlier) -> BoxFut<'_, Result<Outcome, String>> {
        Box::pin(self.roll_back_now(to, earlier))
    }
}

/// Whether the start would take `good` on the factory layer installed now,
/// as T08-11's fallback lays it out (its overlay on that layer): its view is
/// materialized beside the others, checked as steps 8–10 would check it
/// (`boot::startable`), and removed. A crash in between leaves it for
/// T08's next prune of `harness.d/`. The outer `Err`: it could not be
/// checked.
fn startable(v: &Volume, paths: &Paths, good: GenerationId) -> Result<Result<(), String>, String> {
    let name = {
        let lock = v.store.lock().map_err(|e| e.to_string())?;
        andromeda_harness::view::materialize(&v.store, &lock, &v.layout.view, good)
            .map_err(|e| format!("generation {good} cannot be materialized: {e}"))?
    };
    let view = v.layout.view.views.join(&name);
    let checked = crate::boot::startable(paths, &view, good);
    if let Err(error) = remove_view(&view) {
        tracing::warn!(%error, view = %view.display(), "the view checked before the fallback could not be removed");
    }
    Ok(checked)
}

/// Remove a sealed view (directories 0555): each directory writable again
/// first, never following a link.
fn remove_view(view: &Path) -> std::io::Result<()> {
    fn open_up(dir: &Path) -> std::io::Result<()> {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                open_up(&entry.path())?;
            }
        }
        Ok(())
    }
    open_up(view)?;
    std::fs::remove_dir_all(view)
}

/// What T08-11 answered: a rollback, with the generation it went back to,
/// or anything else.
enum Made {
    RolledBack(Box<Applied>, Option<GenerationId>),
    Not(Fallback),
}

/// The store and where an apply writes, opened for one blocking job.
struct Volume {
    store: GenerationStore,
    layout: ApplyLayout,
}

impl Volume {
    /// The groups LISA-domain files get are those `andromeda-init` gave the
    /// volume: the kernel's (`kernel/`) and the harness's (`LISA_HOME`).
    fn open(paths: &Paths) -> Result<Self, String> {
        let at = |p: &Path, e: &dyn std::fmt::Display| format!("{}: {e}", p.display());
        let store = GenerationStore::open(&paths.generations_dir())
            .map_err(|e| at(&paths.generations_dir(), &e))?;
        let gid = |p: &Path| std::fs::metadata(p).map(|m| m.gid()).map_err(|e| at(p, &e));
        let groups = Groups {
            kernel: gid(&paths.kernel_dir())?,
            harness: gid(&paths.lisa_home())?,
        };
        Ok(Self {
            store,
            layout: ApplyLayout::of(paths, groups),
        })
    }
}
