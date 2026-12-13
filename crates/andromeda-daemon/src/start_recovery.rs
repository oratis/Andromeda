//! Startup step 8 beyond activating the current generation: F07 §4.1's
//! recovery decisions (T04 §4.3, T08 §4.8, §4.10).
//!
//! - [`recover`], first, before anything reads the LISA tree or the view:
//!   T08-8's recovery of an interrupted apply. An activation it finds
//!   switched but not acknowledged is settled as T04-11's `settle` would
//!   have: verified, or a rollback's own generation, it is acknowledged;
//!   not verified, its verification is recorded as failed (`interrupted`),
//!   it is acknowledged, and the generation it replaced comes back
//!   (proposer `system`, `generation.rolled_back`). A current generation
//!   whose recorded verification failed before its rollback was made is
//!   rolled back the same way, journal or not. A rollback's own generation
//!   is never rolled back.
//! - [`count`], after the current generation is active: the boot counter
//!   in `kernel/boot.json`. The same generation started three times
//!   without settling falls back to `good` through the start's
//!   [`Rollback`] port (T08-11's fallback with its gate), tried once per
//!   generation; [`settled`] clears the count once the kernel has served a
//!   while without safe mode, and [`forgive`] takes back the attempt of a
//!   start that ended for a reason the generation is not to blame for.
//!
//! The executor starts after step 8 (step 7 and later), so nothing here
//! runs the package step: an interrupted apply's packages stay as they are
//! (its journal says so, and stays until they are undone), and a rollback
//! made here leaves what the change installed.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::Duration;

use andromeda_core::{ChangeId, GenerationId, Paths, Principal};
use andromeda_harness::PackageDiff;
use andromeda_harness::apply::{
    self, Applied, ApplyLayout, Groups, Journal, PackageFailure, PackageRun, PackageStep, Recovery,
};
use andromeda_harness::store::{GenerationStore, Source, VerifyCheck, VerifyResult};
use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::safe_mode::{Earlier, Outcome, Rollback};
use crate::startup::{StartupFailure, Step};

/// Starts of the same generation before it falls back (F07 §4.1).
pub const FALLBACK_AFTER: u32 = 3;

/// How long the kernel serves without safe mode before a start counts as
/// settled (F07 §4.1: 60 s after step 14; steps 13 and 14 are not run yet,
/// so after step 12 here).
pub const SETTLED_AFTER: Duration = Duration::from_secs(60);

/// The check a verification recorded at the start names: the activation
/// was interrupted before its verification had a result.
pub const INTERRUPTED: &str = "interrupted";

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

/// The current generation, when its recorded verification failed and it
/// is not a rollback's own: with the generation it replaced.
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
        (Source::Rollback { .. }, _, _) => None,
        (_, Some(verify), Some(parent)) if !verify.ok => Some((current, parent)),
        _ => None,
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
) -> Result<(), StartupFailure> {
    let store = GenerationStore::open(&paths.generations_dir())
        .map_err(|e| store_failure(&paths.generations_dir().display().to_string(), &e))?;
    if !journals(&paths.changes_dir())? && failed_current(&store)?.is_none() {
        return Ok(());
    }
    let layout = layout(paths)?;
    let recovered = apply::recover(&store, &layout, &NotYet)
        .map_err(|e| store_failure("recovering an interrupted apply", &e))?;
    for done in &recovered {
        match &done.outcome {
            Recovery::Activated => settle(&store, &layout, &done.journal, audit, now).await?,
            Recovery::RolledBack { packages, .. } if done.awaits_acknowledge() => {
                tracing::warn!(
                    change = %done.journal.change,
                    ?packages,
                    "an interrupted apply is undone, but its packages are not: its journal stays"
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
        roll_back(
            &store,
            &layout,
            current,
            parent,
            "verification_failed",
            audit,
            now,
        )
        .await?;
    }
    Ok(())
}

/// An activation switched but not acknowledged (see the module).
async fn settle(
    store: &GenerationStore,
    layout: &ApplyLayout,
    journal: &Journal,
    audit: &AuditLog,
    now: DateTime<Utc>,
) -> Result<(), StartupFailure> {
    let generation = journal.to;
    let mut meta = store
        .meta(generation)
        .map_err(|e| store_failure(&format!("generation {generation}"), &e))?;
    let acknowledge = || {
        apply::acknowledge(layout, &journal.change)
            .map_err(|e| store_failure("acknowledging an interrupted apply", &e))
    };
    match (&meta.source.clone(), &meta.verify.clone()) {
        (Source::Rollback { to }, _) => {
            // Its maker records it before acknowledging; the start does
            // when it could not (a record may come twice, marked).
            record(
                audit,
                "generation.rolled_back",
                format!(
                    "generation {generation} is generation {to} again (recovered at the start)"
                ),
                generation,
                journal.change,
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
            acknowledge()
        }
        (_, Some(verify)) if verify.ok => acknowledge(),
        (_, verify) => {
            let unverified = verify.is_none();
            if unverified {
                record(
                    audit,
                    "generation.activated",
                    format!("generation {generation} was activated (recovered at the start, not verified)"),
                    generation,
                    journal.change,
                    json!({
                        "generation": generation,
                        "previous": journal.from,
                        "recovered": true,
                        "verified": false,
                    }),
                    now,
                )
                .await?;
                // Recorded before the journal goes: a crash from here on
                // still finds a failed verification to roll back.
                meta.verify = Some(VerifyResult {
                    ok: false,
                    checks: vec![VerifyCheck {
                        name: INTERRUPTED.into(),
                        ok: false,
                        ms: 0,
                    }],
                });
                let lock = store
                    .lock()
                    .map_err(|e| store_failure("generations/.lock", &e))?;
                store
                    .update_meta(&lock, &meta)
                    .map_err(|e| store_failure(&format!("generation {generation}"), &e))?;
            }
            acknowledge()?;
            let reason = if unverified {
                "unverified_at_start"
            } else {
                "verification_failed"
            };
            roll_back(store, layout, generation, journal.from, reason, audit, now).await
        }
    }
}

/// Back from `from` to `to` (T08-11, proposer `system`), recorded, then
/// acknowledged. LISA's writes on the way (`drift_pending`) leave `from`
/// current with its failed verification, for the next start; the drift
/// scan handles them.
async fn roll_back(
    store: &GenerationStore,
    layout: &ApplyLayout,
    from: GenerationId,
    to: GenerationId,
    reason: &str,
    audit: &AuditLog,
    now: DateTime<Utc>,
) -> Result<(), StartupFailure> {
    let applied: Applied = match apply::rollback_unverified(store, layout, to, now) {
        Ok(applied) => applied,
        Err(err) if err.code() == "drift_pending" => {
            tracing::error!(error = %err, %from, %to, "generation {from} failed its verification, but LISA's writes stand in the way of the rollback: it stays current until they are scanned");
            return Ok(());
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
            "generation {} is generation {to} again: generation {from} {}",
            applied.generation,
            if reason == "verification_failed" {
                "failed its verification"
            } else {
                "was never verified"
            }
        ),
        applied.generation,
        applied.change,
        json!({
            "generation": applied.generation,
            "previous": applied.previous,
            "to": to,
            "proposer": "system",
            "reason": reason,
            "warnings": applied.warnings,
        }),
        now,
    )
    .await?;
    apply::acknowledge(layout, &applied.change)
        .map_err(|e| store_failure("acknowledging the rollback", &e))
}

async fn record(
    audit: &AuditLog,
    kind: &'static str,
    summary: String,
    generation: GenerationId,
    change: ChangeId,
    data: serde_json::Value,
    now: DateTime<Utc>,
) -> Result<(), StartupFailure> {
    let mut event = AuditEvent::new(kind, Principal::Kernel, summary);
    event.generation = Some(generation);
    event.change = Some(change);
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
    /// The last fallback this counter tried, for the generation it names:
    /// never twice for the same one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<FallbackAttempt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FallbackAttempt {
    pub attempted_for: u64,
    pub to: u64,
    pub result: FallbackResult,
    /// The generation the rollback wrote, when it got that far.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// For a person: why it was not made, or failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackResult {
    /// Written before the port is called: a crash in the middle counts.
    Started,
    RolledBack,
    Failed,
    NeedsPerson,
    NotMade,
}

const COUNT_VERSION: u8 = 1;

/// `kernel/boot.json`, or `None` when there is none.
///
/// # Errors
/// It cannot be read or is not a counter.
pub fn read(path: &Path) -> Result<Option<BootCount>, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn write(path: &Path, count: &BootCount) {
    let written = serde_json::to_vec(count)
        .map_err(std::io::Error::other)
        .and_then(|bytes| crate::boot::write_private(path, &bytes));
    if let Err(error) = written {
        // A counter that cannot be written only loses the fallback after
        // repeated failed starts; it does not refuse this one.
        tracing::error!(%error, path = %path.display(), "the boot counter could not be written");
    }
}

/// The current generation after the count: `current`, or the generation
/// the fallback made current (see the module).
pub(crate) async fn count(
    paths: &Paths,
    current: GenerationId,
    good: Option<GenerationId>,
    rollback: &dyn Rollback,
    now: DateTime<Utc>,
) -> GenerationId {
    let path = paths.boot_file();
    let file = read(&path).unwrap_or_else(|why| {
        tracing::warn!(%why, "the boot counter cannot be read: counting again from this start");
        None
    });
    let mut fallback = file.as_ref().and_then(|f| f.fallback.clone());
    let attempts = file
        .as_ref()
        .filter(|f| f.generation == current.get())
        .map_or(0, |f| f.attempts);
    let mut next = BootCount {
        v: COUNT_VERSION,
        generation: current.get(),
        attempts: attempts.saturating_add(1),
        last_attempt_at: now,
        fallback: fallback.clone(),
    };
    let to = good.filter(|g| *g != current);
    let tried = fallback
        .as_ref()
        .is_some_and(|f| f.attempted_for == current.get());
    match to {
        Some(to) if attempts >= FALLBACK_AFTER && !tried && rollback.available() => {
            let earlier = Earlier {
                attempted_for: fallback
                    .as_ref()
                    .and_then(|f| GenerationId::new(f.attempted_for).ok()),
                failed: fallback
                    .as_ref()
                    .is_some_and(|f| f.result == FallbackResult::Failed),
            };
            tracing::warn!(%current, %to, attempts, "generation {current} did not settle in {attempts} starts: falling back to good");
            let mut attempt = FallbackAttempt {
                attempted_for: current.get(),
                to: to.get(),
                result: FallbackResult::Started,
                generation: None,
                why: None,
            };
            next.fallback = Some(attempt.clone());
            write(&path, &next);
            let made = match rollback.roll_back(to, earlier).await {
                Ok(Outcome::Verified { generation, .. }) => {
                    attempt.result = FallbackResult::RolledBack;
                    attempt.generation = Some(generation.get());
                    Some(generation)
                }
                Ok(Outcome::Failed {
                    generation,
                    failed_checks,
                }) => {
                    attempt.result = FallbackResult::Failed;
                    attempt.generation = Some(generation.get());
                    attempt.why = Some(failed_checks.join(", "));
                    Some(generation)
                }
                Ok(Outcome::NeedsPerson { why, .. }) => {
                    attempt.result = FallbackResult::NeedsPerson;
                    attempt.why = Some(why);
                    None
                }
                Ok(Outcome::NotMade(why)) => {
                    attempt.result = FallbackResult::NotMade;
                    attempt.why = Some(why);
                    None
                }
                Err(why) => {
                    attempt.result = FallbackResult::Failed;
                    attempt.why = Some(why);
                    None
                }
            };
            tracing::warn!(?attempt, "the boot counter's fallback");
            fallback = Some(attempt);
            next.fallback = fallback;
            if let Some(generation) = made {
                // A new current generation: its own first start.
                next.generation = generation.get();
                next.attempts = 1;
                write(&path, &next);
                return generation;
            }
        }
        Some(_) if attempts >= FALLBACK_AFTER && tried => {
            tracing::error!(%current, attempts, ?fallback, "generation {current} keeps failing to start and its fallback was tried already: a person decides");
        }
        Some(_) if attempts >= FALLBACK_AFTER => {
            tracing::error!(%current, attempts, "generation {current} keeps failing to start, and this build cannot fall back");
        }
        _ => {}
    }
    write(&path, &next);
    current
}

/// The kernel served [`SETTLED_AFTER`] without safe mode: the attempts
/// clear (F07 §4.1).
pub fn settled(paths: &Paths) {
    let path = paths.boot_file();
    if let Ok(Some(mut file)) = read(&path)
        && file.attempts != 0
    {
        file.attempts = 0;
        write(&path, &file);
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
        write(&path, &file);
    }
}

/// Whether a refused start is the generation's to answer for: then its
/// attempt stands.
#[must_use]
pub fn counts(failure: &StartupFailure) -> bool {
    failure.step == Step::Generation || failure.code == "generation_policy_invalid"
}
