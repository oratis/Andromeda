//! Startup step 8 beyond activating the current generation: F07 §4.1's
//! recovery decisions (T04 §4.3, T08 §4.8, §4.10).
//!
//! - [`recover`], first, before anything reads the LISA tree or the view:
//!   T08-8's recovery of an interrupted apply, which restores the LISA
//!   domain to `current`. An activation it finds switched but not
//!   acknowledged keeps `current` (F07 §4.1), and what its maker would
//!   have recorded before acknowledging is caught up first: a rollback's
//!   `generation.rolled_back`, a drift adoption's `drift.adopted`, a
//!   change's `generation.activated` (marked `verified: false` when its
//!   verification has no result; the start itself runs what verification
//!   checks, and the boot counter catches a generation that does not
//!   settle). Only a change whose verification is recorded as failed is
//!   rolled back here, T08 §4.8 step 9's rollback the interrupted `settle`
//!   did not get to: to the generation it replaced, proposed by `system`,
//!   journal or not. A rollback's own generation never is.
//! - [`count`], after the current generation is active: the boot counter
//!   in `kernel/boot.json`. When the same generation has started three
//!   times without settling, the kernel's own crash loop enters safe mode
//!   (service `andromedad`), so the safe-mode decision that follows makes
//!   the fallback to `good` through the start's rollback port, T08-11's
//!   with its gate, once per generation, and a fallback that needs a
//!   person is a pending item there (#345 review). [`settled`] clears the
//!   count once the kernel has served a while without safe mode;
//!   [`forgive`] takes back the attempt of a start that ended for a reason
//!   the generation is not to blame for.
//!
//! The executor starts after step 8 (step 7 and later), so step 8 itself
//! runs no package step: an interrupted apply whose package step ran keeps
//! its journal, and a rollback made here leaves what the change installed,
//! and says so. Once the executor is open, [`recover_packages`] (boot,
//! before the change service) recovers those journals again with the real
//! step (#380 review): an undo that works clears the journal; one that
//! fails, or packages nobody can tell about, are recorded for the operator
//! (`generation.rolled_back`, reason `interrupted_apply`, `packages_left`)
//! and the journal is acknowledged. That is one try per start: with the
//! helper not connected the undo fails and the packages go to the operator
//! at once, so no journal refuses every later apply.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use andromeda_core::{ChangeId, GenerationId, Paths, Principal};
use andromeda_harness::PackageDiff;
use andromeda_harness::apply::{
    self, Applied, ApplyLayout, Groups, Journal, PackageFailure, PackageRun, PackageStep,
    PackagesBack, Recovery,
};
use andromeda_harness::store::{GenerationStore, Source};
use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::safe_mode::{Generations, Rollback, SafeMode};
use crate::startup::{StartupFailure, Step};
use crate::supervisor::CriticalFailure;

/// Starts of the same generation before it falls back (F07 §4.1).
pub const FALLBACK_AFTER: u32 = 3;

/// How long the kernel serves without safe mode before a start counts as
/// settled (F07 §4.1: 60 s after step 14; steps 13 and 14 are not run yet,
/// so after step 12 here).
pub const SETTLED_AFTER: Duration = Duration::from_secs(60);

/// The service name a boot loop enters safe mode under: the kernel's own
/// crash loop. No supervised service has it.
pub const KERNEL_SERVICE: &str = "andromedad";

/// Skill text an interrupted fallback's drift scan takes in counts as
/// tainted (as #336's): nobody can tell which sessions ran meanwhile.
const ADOPTED_TAINTED: bool = true;

/// The package step of step 8: there is none yet.
struct NotYet;

const NOT_YET: &str = "the executor starts after step 8: the packages of an interrupted apply \
                       are undone once it runs, and may still be installed";

impl PackageStep for NotYet {
    fn run(
        &self,
        _: &ChangeId,
        _: GenerationId,
        _: &PackageDiff,
        _: &mut dyn FnMut(&PackageRun) -> Result<(), String>,
    ) -> Result<PackageRun, PackageFailure> {
        Err(PackageFailure {
            why: NOT_YET.into(),
            partial: None,
        })
    }

    fn undo(&self, _: &ChangeId, _: GenerationId, _: &PackageRun) -> Result<Vec<String>, String> {
        Err(NOT_YET.into())
    }
}

fn failure(message: String) -> StartupFailure {
    StartupFailure::new(
        Step::Generation,
        "no_usable_generation",
        message,
        "check generations/, harness.d/ and kernel/changes/ on the state volume (T08 §4.8); \
         `sudo andromeda rescue status` shows what is pending",
    )
}

fn store_failure(what: &str, e: &dyn std::fmt::Display) -> StartupFailure {
    failure(format!("{what}: {e}"))
}

/// The groups LISA-domain files get are those `andromeda-init` gave the
/// volume: the kernel's (`kernel/`) and the harness's (`LISA_HOME`).
fn layout(paths: &Paths) -> Result<ApplyLayout, StartupFailure> {
    let gid = |p: &Path| {
        std::fs::metadata(p)
            .map(|m| m.gid())
            .map_err(|e| failure(format!("{}: {e}", p.display())))
    };
    Ok(ApplyLayout::of(
        paths,
        Groups {
            kernel: gid(&paths.kernel_dir())?,
            harness: gid(&paths.lisa_home())?,
        },
    ))
}

/// Whether `kernel/changes/` holds a journal.
fn journals(dir: &Path) -> Result<bool, StartupFailure> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(failure(format!("{}: {e}", dir.display()))),
    };
    for entry in entries {
        let entry = entry.map_err(|e| failure(format!("{}: {e}", dir.display())))?;
        if entry.path().join(apply::JOURNAL).exists() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The current generation, when it is a change whose recorded
/// verification failed: with the generation it replaced.
fn failed_current(
    store: &GenerationStore,
) -> Result<Option<(GenerationId, GenerationId)>, StartupFailure> {
    let Some(current) = store
        .pointers()
        .map_err(|e| store_failure("generations/", &e))?
        .current
    else {
        return Ok(None);
    };
    let meta = store
        .meta(current)
        .map_err(|e| store_failure(&format!("generation {current}"), &e))?;
    Ok(match (&meta.source, &meta.verify, meta.parent) {
        (Source::Change { .. }, Some(verify), Some(parent)) if !verify.ok => {
            Some((current, parent))
        }
        _ => None,
    })
}

/// What step 8 found of a change an interrupted apply left, for T08-7's
/// `ChangeService` to settle a record a crash left in `applying` or
/// `verifying`: it opens at the end of step 10, so boot hands these over
/// then ([`crate::boot::Booted::recovered_changes`]). Journals that are not a
/// change's (a rollback's, an adoption's) are listed too; the service
/// ignores ids it has no record of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredChange {
    pub change: ChangeId,
    pub outcome: ChangeOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeOutcome {
    /// Its activation stands; `verified: false` when its verification had
    /// no result (`applied`, unverified).
    Activated {
        generation: GenerationId,
        previous: GenerationId,
        verified: bool,
    },
    /// Its verification failed and the generation it replaced is back
    /// (`rolled_back`), with the checks that failed.
    RolledBack { failures: Vec<String> },
    /// It never switched and is undone (back to `approved`).
    NotActivated,
    /// The store names no generation for it ([`outcome_of`]): never
    /// activated, pruned since, or a rollback (whose generation names
    /// where it went, not its change). Not evidence of anything: the
    /// record stays as it is unless step 8's journal said otherwise
    /// ([`crate::boot::Booted::recovered_changes`]).
    Unknown,
}

/// What became of `change`, as the store says it: the generation it made
/// (its source names it) and that generation's verification, and whether
/// a rollback followed a failed one. For T08-7's `ChangeService` to settle
/// a record a crash left in `applying` or `verifying` whenever it looks,
/// so nothing depends on [`crate::boot::Booted::recovered_changes`]
/// surviving the start (#345 re-review minor 2).
///
/// # Errors
/// The store cannot be read.
pub fn outcome_of(
    store: &GenerationStore,
    change: ChangeId,
) -> Result<ChangeOutcome, andromeda_harness::store::StoreError> {
    let mut metas = std::collections::BTreeMap::new();
    for generation in store.list()? {
        metas.insert(generation, store.meta(generation)?);
    }
    let Some(made) = metas
        .values()
        .find(|m| matches!(m.source, Source::Change { change: c } if c == change))
    else {
        return Ok(ChangeOutcome::Unknown);
    };
    let previous = made.parent.unwrap_or(made.generation);
    Ok(match &made.verify {
        Some(verify) if !verify.ok => {
            // The rollback that followed it, possibly after a drift
            // adoption made on the way (its parent is the adoption, whose
            // parent is the failed generation; #345 review).
            let rolled_back = metas.values().any(|m| {
                if !matches!(m.source, Source::Rollback { .. }) {
                    return false;
                }
                let mut parent = m.parent;
                while let Some(p) = parent {
                    if p == made.generation {
                        return true;
                    }
                    match metas.get(&p) {
                        Some(meta) if matches!(meta.source, Source::Drift {}) => {
                            parent = meta.parent;
                        }
                        _ => return false,
                    }
                }
                false
            });
            if rolled_back {
                ChangeOutcome::RolledBack {
                    failures: failed_checks(Some(verify)),
                }
            } else {
                ChangeOutcome::Activated {
                    generation: made.generation,
                    previous,
                    verified: false,
                }
            }
        }
        verify => ChangeOutcome::Activated {
            generation: made.generation,
            previous,
            verified: verify.as_ref().is_some_and(|v| v.ok),
        },
    })
}

/// Before anything reads the LISA tree or the view (see the module).
///
/// # Errors
/// `no_usable_generation` when the store or the journals cannot be read or
/// the recovery fails; `audit_unwritable` when a record cannot be written.
pub(crate) async fn recover(
    paths: &Paths,
    audit: &AuditLog,
    now: DateTime<Utc>,
) -> Result<Vec<RecoveredChange>, StartupFailure> {
    let store = GenerationStore::open(&paths.generations_dir())
        .map_err(|e| store_failure(&paths.generations_dir().display().to_string(), &e))?;
    if !journals(&paths.changes_dir())? && failed_current(&store)?.is_none() {
        return Ok(Vec::new());
    }
    let mut changes = Vec::new();
    let layout = layout(paths)?;
    let recovered = apply::recover(&store, &layout, &NotYet)
        .map_err(|e| store_failure("recovering an interrupted apply", &e))?;
    for done in &recovered {
        let outcome = match &done.outcome {
            Recovery::Activated => settle(&store, &layout, &done.journal, audit, now).await?,
            Recovery::RolledBack { .. } => ChangeOutcome::NotActivated,
        };
        changes.push(RecoveredChange {
            change: done.journal.change,
            outcome,
        });
        match &done.outcome {
            Recovery::Activated => {}
            Recovery::RolledBack { packages, .. } if done.awaits_acknowledge() => {
                tracing::warn!(
                    change = %done.journal.change,
                    ?packages,
                    "an interrupted apply is undone, but its packages are not: its journal stays until the executor can undo them"
                );
            }
            Recovery::RolledBack { .. } => tracing::info!(
                change = %done.journal.change,
                generation = %done.current,
                "an interrupted apply is undone"
            ),
        }
    }
    if let Some((current, parent)) = failed_current(&store)? {
        let meta = store
            .meta(current)
            .map_err(|e| store_failure(&format!("generation {current}"), &e))?;
        // No journal: what its package step ran is not known here.
        let made = roll_back(&store, &layout, current, parent, None, audit, now).await?;
        if let Source::Change { change } = meta.source {
            changes.push(RecoveredChange {
                change,
                outcome: if made {
                    ChangeOutcome::RolledBack {
                        failures: failed_checks(meta.verify.as_ref()),
                    }
                } else {
                    ChangeOutcome::Activated {
                        generation: current,
                        previous: parent,
                        verified: false,
                    }
                },
            });
        }
    }
    Ok(changes)
}

fn failed_checks(verify: Option<&andromeda_harness::store::VerifyResult>) -> Vec<String> {
    verify.map_or_else(Vec::new, |v| {
        v.checks
            .iter()
            .filter(|c| !c.ok)
            .map(|c| c.name.clone())
            .collect()
    })
}

/// The packages a journal's change may have installed: its plan, when the
/// package step ran.
fn packages_of(journal: &Journal) -> Vec<String> {
    if journal.packages.is_some() {
        journal.packages_planned.clone()
    } else {
        Vec::new()
    }
}

/// An activation switched but not acknowledged (see the module): what
/// became of it.
async fn settle(
    store: &GenerationStore,
    layout: &ApplyLayout,
    journal: &Journal,
    audit: &AuditLog,
    now: DateTime<Utc>,
) -> Result<ChangeOutcome, StartupFailure> {
    let stands = |verified| ChangeOutcome::Activated {
        generation: journal.to,
        previous: journal.from,
        verified,
    };
    // A person's `rollback_to` is a change record too: its outcome is what
    // its verification says, never assumed.
    let generation = journal.to;
    let meta = store
        .meta(generation)
        .map_err(|e| store_failure(&format!("generation {generation}"), &e))?;
    let verified = meta.verify.as_ref().is_some_and(|v| v.ok);
    let acknowledge = || {
        apply::acknowledge(layout, &journal.change)
            .map_err(|e| store_failure("acknowledging an interrupted apply", &e))
    };
    // Its maker records it before acknowledging; the start does when it
    // could not (a record may come twice, marked `recovered`).
    match &meta.source {
        Source::Rollback { to } => {
            record(
                audit,
                "generation.rolled_back",
                format!(
                    "generation {generation} is generation {to} again (recovered at the start)"
                ),
                generation,
                Some(journal.change),
                json!({
                    "generation": generation,
                    "previous": journal.from,
                    "to": to,
                    "proposer": meta.proposer,
                    "recovered": true,
                }),
                now,
            )
            .await?;
            acknowledge().map(|()| stands(verified))
        }
        Source::Drift {} => {
            record(
                audit,
                "drift.adopted",
                format!(
                    "generation {generation} takes in LISA's skill text (recovered at the start)"
                ),
                generation,
                None,
                json!({
                    "generation": generation,
                    "previous": journal.from,
                    "paths": journal.paths,
                    "tainted": meta.tainted,
                    "recovered": true,
                }),
                now,
            )
            .await?;
            acknowledge().map(|()| stands(verified))
        }
        Source::Change { .. } => {
            settle_change(store, layout, journal, meta.verify.as_ref(), audit, now).await
        }
        _ => acknowledge().map(|()| stands(verified)),
    }
}

/// A change's activation switched but not acknowledged: kept, or rolled
/// back when its verification is recorded as failed (see the module).
async fn settle_change(
    store: &GenerationStore,
    layout: &ApplyLayout,
    journal: &Journal,
    verify: Option<&andromeda_harness::store::VerifyResult>,
    audit: &AuditLog,
    now: DateTime<Utc>,
) -> Result<ChangeOutcome, StartupFailure> {
    let generation = journal.to;
    let acknowledge = || {
        apply::acknowledge(layout, &journal.change)
            .map_err(|e| store_failure("acknowledging an interrupted apply", &e))
    };
    let stands = |verified| ChangeOutcome::Activated {
        generation,
        previous: journal.from,
        verified,
    };
    match verify {
        Some(verify) if verify.ok => acknowledge().map(|()| stands(true)),
        Some(_) => {
            // T08 §4.8 step 9: the failed change goes, as `settle` would
            // have made it go. The packages its step ran stay installed:
            // the record says which.
            acknowledge()?;
            let made = roll_back(
                store,
                layout,
                generation,
                journal.from,
                Some(&packages_of(journal)),
                audit,
                now,
            )
            .await?;
            Ok(if made {
                ChangeOutcome::RolledBack {
                    failures: failed_checks(verify),
                }
            } else {
                // LISA's writes kept it current: still failed, for the
                // next start to roll back.
                stands(false)
            })
        }
        None => {
            record(
                audit,
                "generation.activated",
                format!(
                    "generation {generation} was activated (recovered at the start, not verified)"
                ),
                generation,
                Some(journal.change),
                json!({
                    "generation": generation,
                    "previous": journal.from,
                    "recovered": true,
                    "verified": false,
                    "packages": packages_of(journal),
                }),
                now,
            )
            .await?;
            acknowledge().map(|()| stands(false))
        }
    }
}

/// Back from `from`, whose verification failed, to `to` (T08-11, proposer
/// `system`), recorded, then acknowledged: `true` once made.
/// `packages_left` is what the change's package step may have installed;
/// `None` when that is not known (recorded as `null`, never as none). LISA's writes on the way
/// (`drift_pending`) are scanned first and its skill text taken in, as
/// T08-13's `adopt` does (#336's way), then the rollback is asked once
/// more; still in the way, `from` stays current with its failed
/// verification for the next start, and the start goes on.
async fn roll_back(
    store: &GenerationStore,
    layout: &ApplyLayout,
    from: GenerationId,
    to: GenerationId,
    packages_left: Option<&[String]>,
    audit: &AuditLog,
    now: DateTime<Utc>,
) -> Result<bool, StartupFailure> {
    let applied: Applied = match apply::rollback_unverified(store, layout, to, now) {
        Ok(applied) => applied,
        Err(err) if err.code() == "drift_pending" => {
            if !adopt_drift(store, layout, audit, now).await? {
                tracing::error!(error = %err, %from, %to, "generation {from} failed its verification, but protected LISA writes stand in the way of the rollback: it stays current until they are reverted");
                return Ok(false);
            }
            match apply::rollback_unverified(store, layout, to, now) {
                Ok(applied) => applied,
                Err(err) if err.code() == "drift_pending" => {
                    tracing::error!(error = %err, %from, %to, "generation {from} failed its verification, but LISA's writes stand in the way of the rollback: it stays current until they are handled");
                    return Ok(false);
                }
                Err(err) => {
                    return Err(store_failure(
                        &format!("rolling generation {from} back to {to}"),
                        &err,
                    ));
                }
            }
        }
        Err(err) => {
            return Err(store_failure(
                &format!("rolling generation {from} back to {to}"),
                &err,
            ));
        }
    };
    record(
        audit,
        "generation.rolled_back",
        format!(
            "generation {} is generation {to} again: generation {from} failed its verification",
            applied.generation
        ),
        applied.generation,
        Some(applied.change),
        json!({
            "generation": applied.generation,
            "previous": applied.previous,
            "to": to,
            "proposer": "system",
            "reason": "verification_failed",
            "packages_left": packages_left,
            "warnings": applied.warnings,
        }),
        now,
    )
    .await?;
    apply::acknowledge(layout, &applied.change)
        .map_err(|e| store_failure("acknowledging the rollback", &e))?;
    Ok(true)
}

/// T08-13 before the rollback is asked again: scan, and take in the skill
/// text LISA wrote (free drift), as tainted, recorded before its journal
/// is acknowledged; `true` when the rollback is worth asking again. Not
/// while protected drift is in the way too: it is not reverted here, so
/// the rollback would stay blocked, and an adoption would make a drift
/// generation current over the failed one, which then no later start
/// would roll back (#345 review).
async fn adopt_drift(
    store: &GenerationStore,
    layout: &ApplyLayout,
    audit: &AuditLog,
    now: DateTime<Utc>,
) -> Result<bool, StartupFailure> {
    let drift = apply::scan(store, layout).map_err(|e| store_failure("the drift scan", &e))?;
    if !drift.protected.is_empty() || drift.free.is_empty() {
        return Ok(false);
    }
    let Some(adopted) = apply::adopt(store, layout, &drift.free, ADOPTED_TAINTED, now)
        .map_err(|e| store_failure("adopting LISA's skill text", &e))?
    else {
        return Ok(false);
    };
    let generation = adopted.applied.generation;
    record(
        audit,
        "drift.adopted",
        format!("generation {generation} takes in LISA's skill text"),
        generation,
        None,
        json!({
            "generation": generation,
            "previous": adopted.applied.previous,
            "paths": adopted.paths,
            "tainted": ADOPTED_TAINTED,
        }),
        now,
    )
    .await?;
    apply::acknowledge(layout, &adopted.applied.change)
        .map_err(|e| store_failure("acknowledging the adoption", &e))?;
    Ok(true)
}

/// Once the executor serves (after step 7; #380 review blocker): an
/// interrupted apply whose package step ran kept its journal at step 8,
/// where nothing could undo the packages yet ([`NotYet`]), and every later
/// apply would be refused `recovery_pending` for good. Recovered again now
/// with the real package step (`packages`): an undo that works clears the
/// journal. One that still fails, or packages nobody can tell about, are
/// recorded for the operator (`generation.rolled_back`, reason
/// `interrupted_apply`, with `packages_left`), and then the journal is
/// acknowledged. An activation still waiting for its record is left to
/// step 8 of the next start. Failures are logged: the start goes on.
pub async fn recover_packages(
    paths: &Paths,
    audit: &AuditLog,
    packages: Arc<dyn PackageStep + Send + Sync>,
    now: DateTime<Utc>,
) {
    match journals(&paths.changes_dir()) {
        Ok(false) => return,
        Ok(true) => {}
        Err(e) => {
            tracing::error!(error = %e.message, "cannot look for interrupted applies after the executor opened");
            return;
        }
    }
    let (store, layout) = match (
        GenerationStore::open(&paths.generations_dir()),
        layout(paths),
    ) {
        (Ok(store), Ok(layout)) => (store, layout),
        (Err(e), _) => {
            tracing::error!(error = %e, "the store cannot be opened to undo an interrupted apply's packages");
            return;
        }
        (_, Err(e)) => {
            tracing::error!(error = %e.message, "no layout to undo an interrupted apply's packages");
            return;
        }
    };
    let run_layout = layout.clone();
    let recovered =
        tokio::task::spawn_blocking(move || apply::recover(&store, &run_layout, &*packages)).await;
    let recovered = match recovered {
        Ok(Ok(recovered)) => recovered,
        Ok(Err(e)) => {
            tracing::error!(error = %e, "an interrupted apply's packages could not be undone");
            return;
        }
        Err(e) => {
            tracing::error!(error = %e, "an interrupted apply's packages could not be undone");
            return;
        }
    };
    for done in recovered {
        let left = match &done.outcome {
            Recovery::RolledBack {
                packages: PackagesBack::Failed(why),
                ..
            } => {
                tracing::error!(change = %done.journal.change, %why, "an interrupted apply's packages could not be undone: left for the operator");
                done.journal.packages_planned.clone()
            }
            Recovery::RolledBack {
                packages: PackagesBack::Unknown(left),
                ..
            } => {
                tracing::error!(change = %done.journal.change, ?left, "an interrupted apply's packages may be installed: left for the operator");
                left.clone()
            }
            // Undone (its journal went), nothing run, or an activation
            // that step 8 records.
            _ => continue,
        };
        let recorded = record(
            audit,
            "generation.rolled_back",
            format!(
                "an interrupted apply of generation {} is undone; its packages are left for the operator",
                done.journal.to
            ),
            done.current,
            Some(done.journal.change),
            json!({
                "from": done.journal.to,
                "to": done.current,
                "reason": "interrupted_apply",
                "recovered": true,
                "packages_left": left,
            }),
            now,
        )
        .await;
        // Unrecorded, the journal stays: the next start tries again.
        if recorded.is_ok()
            && let Err(e) = apply::acknowledge(&layout, &done.journal.change)
        {
            tracing::error!(change = %done.journal.change, error = %e, "the interrupted apply's journal could not be removed");
        }
    }
}

async fn record(
    audit: &AuditLog,
    kind: &'static str,
    summary: String,
    generation: GenerationId,
    change: Option<ChangeId>,
    data: serde_json::Value,
    now: DateTime<Utc>,
) -> Result<(), StartupFailure> {
    let mut event = AuditEvent::new(kind, Principal::Kernel, summary);
    event.generation = Some(generation);
    event.change = change;
    event.data = data;
    audit
        .append(event, Durability::Sync, now)
        .await
        .map(|_| ())
        .map_err(|e| crate::boot::audit_failure(&e))
}

/// `kernel/boot.json` (F07 §4.1, §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootCount {
    pub v: u8,
    /// The generation the attempts are for.
    pub generation: u64,
    /// Starts of it that have not settled.
    pub attempts: u32,
    /// When the last start counted itself: a start that ends for a reason
    /// the generation is not to blame for takes back only its own.
    pub last_attempt_at: DateTime<Utc>,
}

/// The counter's format version.
pub const COUNT_VERSION: u8 = 1;

/// `kernel/boot.json`, or `None` when there is none.
///
/// # Errors
/// It cannot be read, is not a counter, or is of another version.
pub fn read(path: &Path) -> Result<Option<BootCount>, String> {
    let count: BootCount = match std::fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if count.v != COUNT_VERSION {
        return Err(format!(
            "{}: version {} is not {COUNT_VERSION}",
            path.display(),
            count.v
        ));
    }
    Ok(Some(count))
}

fn write(path: &Path, count: &BootCount) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(count).map_err(std::io::Error::other)?;
    crate::boot::write_private(path, &bytes)
}

/// The boot counter for this start (see the module): a boot loop enters
/// safe mode.
///
/// # Errors
/// As [`record_attempt`].
pub(crate) async fn count(
    paths: &Paths,
    current: GenerationId,
    audit: &AuditLog,
    rollback: &dyn Rollback,
    now: DateTime<Utc>,
) -> Result<(), StartupFailure> {
    let path = paths.boot_file();
    let attempts = record_attempt(&path, current, now)?;
    if attempts >= FALLBACK_AFTER
        && enter_safe_mode(paths, current, attempts, audit, rollback, now).await?
    {
        // Safe mode carries the boot loop from here (its marker, its
        // decision, its pending item): the count starts again, so a person
        // clearing safe mode does not see it re-entered at the next start
        // (#345 re-review), and a loop that goes on enters again later.
        if let Ok(Some(mut file)) = read(&path) {
            file.attempts = 0;
            write(&path, &file).map_err(|e| unwritable(&path, &e))?;
        }
    }
    Ok(())
}

fn unwritable(path: &Path, e: &dyn std::fmt::Display) -> StartupFailure {
    StartupFailure::new(
        Step::Generation,
        "boot_count_unwritable",
        format!("cannot write {}: {e}", path.display()),
        "check that kernel/ is the kernel account's and has free space; \
         `sudo andromeda rescue fix-perms`",
    )
}

/// Count this start of `current` in the counter at `path`, and return the
/// starts of it before this one that did not settle. An unreadable
/// counter is kept aside and counts as the threshold reached: its
/// attempts are unknown, and unknown is not safe (ADR 0007).
///
/// # Errors
/// `boot_count_unwritable` when the counter cannot be written: a start
/// that cannot count itself could crash-loop unseen.
pub(crate) fn record_attempt(
    path: &Path,
    current: GenerationId,
    now: DateTime<Utc>,
) -> Result<u32, StartupFailure> {
    let attempts = match read(path) {
        Ok(file) => file
            .filter(|f| f.generation == current.get())
            .map_or(0, |f| f.attempts),
        Err(why) => {
            let aside = path.with_extension(format!("json.unreadable-{}", now.timestamp()));
            let kept = std::fs::rename(path, &aside).is_ok();
            tracing::error!(%why, kept, aside = %aside.display(), "the boot counter cannot be read: counting as if generation {current} had not settled {FALLBACK_AFTER} times");
            FALLBACK_AFTER
        }
    };
    let next = BootCount {
        v: COUNT_VERSION,
        generation: current.get(),
        attempts: attempts.saturating_add(1),
        last_attempt_at: now,
    };
    write(path, &next).map_err(|e| unwritable(path, &e))?;
    Ok(attempts)
}

/// The kernel's own crash loop enters safe mode, unless the marker holds
/// it already: the start's safe-mode decision then rolls back to `good`
/// when it may, or leaves the pending item (F07 §4.3). `true` when it was
/// entered now.
///
/// # Errors
/// `boot_count_unwritable` when the marker cannot be written.
async fn enter_safe_mode(
    paths: &Paths,
    current: GenerationId,
    attempts: u32,
    audit: &AuditLog,
    rollback: &dyn Rollback,
    now: DateTime<Utc>,
) -> Result<bool, StartupFailure> {
    let safe_mode = SafeMode::load(
        paths.safe_mode_file(),
        Arc::new(audit.clone()) as Arc<dyn crate::supervisor::ServiceAudit>,
    );
    if safe_mode
        .marker()
        .is_some_and(|m| m.held().iter().any(|s| s == KERNEL_SERVICE))
    {
        return Ok(false);
    }
    let generations = GenerationStore::open(&paths.generations_dir())
        .ok()
        .and_then(|s| Generations::read(&s).ok())
        .unwrap_or(Generations {
            current,
            good: None,
            rolled_back_to: None,
        });
    // F07 §4.1: only a generation that is not `good` has one to fall back
    // to; a person handles the good one failing.
    if generations.good.is_none_or(|good| good == current) {
        tracing::error!(%current, attempts, "generation {current} keeps failing to start, and there is no other good generation");
        return Ok(false);
    }
    tracing::warn!(%current, attempts, "generation {current} did not settle in {attempts} starts: safe mode");
    let failure = CriticalFailure {
        service: KERNEL_SERVICE.into(),
        restarts: usize::try_from(attempts).unwrap_or(usize::MAX),
        window_seconds: 0,
        last_exit: None,
        reason: format!("generation {current} did not settle in {attempts} starts"),
    };
    // A marker that cannot be written would leave health showing nothing
    // and the decision below nothing to decide on (#345 re-review minor
    // 5): the start is refused instead.
    safe_mode
        .mark(&failure, generations, rollback, now)
        .await
        .map_err(|e| unwritable(&paths.safe_mode_file(), &e))?;
    Ok(true)
}

/// The kernel settled ([`settle_later`]): the attempts clear (F07 §4.1).
pub fn settled(paths: &Paths) {
    let path = paths.boot_file();
    if let Ok(Some(mut file)) = read(&path)
        && file.attempts != 0
    {
        file.attempts = 0;
        if let Err(error) = write(&path, &file) {
            tracing::error!(%error, "the boot counter could not be cleared");
        }
    }
}

/// A start counted at `started_at` ended for a reason the generation is
/// not to blame for (a §3.5 code other than the generation's own, or a
/// graceful stop before it settled): its attempt is taken back, so such
/// ends never cause a fallback (F07 §4.1, F07-A6).
pub fn forgive(paths: &Paths, started_at: DateTime<Utc>) {
    let path = paths.boot_file();
    if let Ok(Some(mut file)) = read(&path)
        && file.last_attempt_at == started_at
        && file.attempts != 0
    {
        file.attempts -= 1;
        if let Err(error) = write(&path, &file) {
            tracing::error!(%error, "the boot counter could not take back this start's attempt");
        }
    }
}

/// F07 §4.1's settling: `after` ([`SETTLED_AFTER`]) of serving without a critical
/// service failing (none added to the safe-mode marker meanwhile; timed
/// from step 12, the supervisor's step 13 runs right after it). Then the
/// attempts clear and the kernel's own boot loop leaves the marker
/// ([`KERNEL_SERVICE`]; the marker goes with it when it held nothing
/// else), so a boot loop's safe mode ends once the kernel runs (#345
/// re-review). Another critical service's failure keeps both.
#[must_use]
pub fn settle_later(
    paths: Paths,
    safe_mode: SafeMode,
    after: Duration,
) -> tokio::task::JoinHandle<()> {
    let held = |safe_mode: &SafeMode| {
        safe_mode
            .marker()
            .map(|m| {
                m.held()
                    .into_iter()
                    .collect::<std::collections::BTreeSet<_>>()
            })
            .unwrap_or_default()
    };
    let before = held(&safe_mode);
    tokio::spawn(async move {
        tokio::time::sleep(after).await;
        if !held(&safe_mode).is_subset(&before) {
            return;
        }
        settled(&paths);
        match safe_mode.settled(KERNEL_SERVICE).await {
            Ok(true) => tracing::info!("the kernel settled: its boot loop's safe mode is over"),
            Ok(false) => {}
            Err(error) => {
                tracing::error!(%error, "the kernel settled, but its boot loop could not leave safe mode");
            }
        }
    })
}

/// This start's settling while the kernel serves (F07 §4.1): started at
/// step 12, ended by a graceful stop.
pub struct Settling {
    task: tokio::task::JoinHandle<()>,
    paths: Paths,
    started_at: DateTime<Utc>,
}

impl Settling {
    #[must_use]
    pub fn start(paths: Paths, safe_mode: SafeMode, started_at: DateTime<Utc>) -> Self {
        Self {
            task: settle_later(paths.clone(), safe_mode, SETTLED_AFTER),
            paths,
            started_at,
        }
    }

    /// A graceful stop before the start settled is not the generation's
    /// failure: this start's attempt is taken back.
    pub fn stopped(self) {
        if !self.task.is_finished() {
            self.task.abort();
            forgive(&self.paths, self.started_at);
        }
    }
}

/// Whether a refused start is the generation's to answer for: then its
/// attempt stands.
#[must_use]
pub fn counts(failure: &StartupFailure) -> bool {
    failure.step == Step::Generation || failure.code == "generation_policy_invalid"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(n: u64) -> GenerationId {
        GenerationId::new(n).unwrap()
    }

    /// #345 review minor 3: an unreadable counter is kept aside and counts
    /// as the threshold reached; a counter that cannot be written refuses
    /// the start. Adversarial: ignoring the write failure lets a start
    /// that could crash-loop go on uncounted.
    #[test]
    fn the_counter_fails_closed() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("boot.json");
        let now = Utc::now();
        assert_eq!(record_attempt(&path, g(2), now).unwrap(), 0);
        assert_eq!(record_attempt(&path, g(2), now).unwrap(), 1);
        std::fs::write(&path, b"{\"v\":7}").unwrap();
        assert_eq!(record_attempt(&path, g(2), now).unwrap(), FALLBACK_AFTER);
        assert_eq!(read(&path).unwrap().unwrap().attempts, FALLBACK_AFTER + 1);
        if rustix::process::geteuid().is_root() {
            return; // root writes anyway
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let failure = record_attempt(&path, g(2), now).unwrap_err();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(failure.code, "boot_count_unwritable");
    }
}
