//! Rollback, pinning, marking good, the observation period and the
//! fallback at start (T08 §4.10, T08-11).
//!
//! A rollback never moves `current` backwards: it writes generation N+1
//! whose overlay is that of the target, with the factory layer installed
//! now, and activates it like any change (§4.8 steps 3–7; verification is
//! T08-9's). Generation numbers only grow, so history stays complete.

use andromeda_core::{ChangeId, GenerationId};
use chrono::{DateTime, Duration, Utc};

use super::{Applied, ApplyError, ApplyLayout, Current, PackageStep, Packages, activate_new};
use crate::change::{ChangeRequest, Proposal, Submitter, propose};
use crate::store::{GenerationStore, Manifest, Meta, Source, StoreError, StoreLock};

/// `POST /v2/generations/rollback` (operator, host) and the fallback at
/// start.
#[derive(Debug, Clone, Copy)]
pub struct Rollback<'a> {
    pub to: GenerationId,
    /// `operator`, `host` or `system` (the fallback at start).
    pub proposer: &'a str,
    pub now: DateTime<Utc>,
}

/// With the lock held: the generation exists.
fn known(
    store: &GenerationStore,
    _lock: &StoreLock,
    generation: GenerationId,
) -> Result<Meta, ApplyError> {
    match store.meta(generation) {
        Ok(meta) => Ok(meta),
        Err(StoreError::NotFound(_)) => Err(ApplyError::UnknownGeneration(generation)),
        Err(err) => Err(err.into()),
    }
}

/// Make the content of `rollback.to` current again as generation N+1.
/// The new generation keeps the target's review flag (§4.9: content from a
/// tainted session stays on the review list until a human clears it), and
/// lists as factory conflicts what the factory layer changed under the
/// target's overlay since it was made.
///
/// # Errors
/// `generation_unknown` when the target does not exist (or was pruned),
/// `nothing_to_roll_back` when it is current or has the same overlay on
/// the same factory layer, a corrupt target, and the errors of an
/// activation ([`super::apply`]).
pub fn rollback(
    store: &GenerationStore,
    layout: &ApplyLayout,
    rollback: &Rollback<'_>,
    packages: &dyn PackageStep,
) -> Result<Applied, ApplyError> {
    rollback_with(store, layout, rollback, Packages::Run(packages), None)
}

/// [`rollback`], only while `expected` is current (checked under the
/// lock): the kernel rolling back a generation that failed its
/// verification (T04-11) must not undo an activation that took the lock
/// first (#340 review).
///
/// # Errors
/// `generation_conflict` when another generation is current; otherwise as
/// [`rollback`].
pub fn rollback_if_current(
    store: &GenerationStore,
    layout: &ApplyLayout,
    rollback: &Rollback<'_>,
    expected: GenerationId,
    packages: &dyn PackageStep,
) -> Result<Applied, ApplyError> {
    rollback_with(
        store,
        layout,
        rollback,
        Packages::Run(packages),
        Some(expected),
    )
}

/// The start's rollback of an activation that was never verified, or
/// whose verification failed (F07 §4.1, T08 §4.8 step 9): back to `to`
/// (the generation it replaced), proposed by `system`. No package step:
/// startup step 8 runs before the executor (step 7 and after), so what the
/// change installed stays until its packages are next aligned; nothing is
/// verified here either, the rest of the start does that. The journal
/// stays for [`super::acknowledge`] once `generation.rolled_back` is
/// recorded.
///
/// # Errors
/// As [`rollback`].
pub fn rollback_unverified(
    store: &GenerationStore,
    layout: &ApplyLayout,
    to: GenerationId,
    now: DateTime<Utc>,
) -> Result<Applied, ApplyError> {
    rollback_with(
        store,
        layout,
        &Rollback {
            to,
            proposer: "system",
            now,
        },
        Packages::Leave,
        None,
    )
}

/// [`rollback`], with the package step or without it (the fallback), and
/// the generation that must be current, if any.
pub(super) fn rollback_with(
    store: &GenerationStore,
    layout: &ApplyLayout,
    rollback: &Rollback<'_>,
    packages: Packages<'_>,
    expected: Option<GenerationId>,
) -> Result<Applied, ApplyError> {
    let lock = store.lock()?;
    super::no_journal(layout)?;
    let target_meta = known(store, &lock, rollback.to)?;
    let current = store
        .pointers()?
        .current
        .ok_or_else(|| StoreError::Invalid("no current generation".into()))?;
    if let Some(expected) = expected
        && current != expected
    {
        return Err(ApplyError::GenerationConflict {
            base: expected,
            current: Some(current),
        });
    }
    // A target whose objects do not match is corrupt and cannot be used
    // (§4.12).
    store.check(rollback.to)?;
    // A current generation whose own objects are missing or do not match
    // (F07 §4.1's "cannot be materialized") is rolled back from without
    // reading what it held (T08 §4.10; coordinator 2026-12-13). Any error
    // counts, one that only could not be read too: a failing disk must not
    // close the way back, and `damaged` claims nothing about the content
    // (what cannot be read counts as changed, and `lisa`'s files are taken
    // as they are on disk).
    let damaged = store.check(current).is_err();
    let base = store.manifest(current)?;
    let target = store.manifest(rollback.to)?;
    if current == rollback.to || target.entries == base.entries {
        return Err(ApplyError::NothingToRollBack(current));
    }
    let generation = store.next_id()?;
    let factory_conflicts = crate::view::conflicts_between(
        store,
        &target.entries,
        &target.factory_digest,
        &base.factory_digest,
    );
    let manifest = Manifest {
        generation,
        // The overlay of the target on the factory layer installed now.
        factory_digest: base.factory_digest.clone(),
        entries: target.entries,
    };
    let meta = Meta {
        generation,
        parent: Some(current),
        created_at: rollback.now,
        source: Source::Rollback { to: rollback.to },
        proposer: rollback.proposer.to_owned(),
        session: None,
        tainted: target_meta.tainted,
        classification: None,
        title: format!("roll back to generation {}", rollback.to),
        verify: None,
        factory_conflicts,
        marked_good_at: None,
    };
    activate_new(
        &Current {
            store,
            lock: &lock,
            layout,
            generation: current,
            manifest: &base,
            damaged,
        },
        &ChangeId::new(),
        &manifest,
        &meta,
        packages,
    )
}

/// `POST /v2/generations/{n}/mark-good`, by a human: record when, clear the
/// review flag (§4.9; only a human may), and move `good` to `generation`
/// unless a newer one is good already.
///
/// # Errors
/// `generation_unknown`, or the store cannot be written.
pub fn mark_good(
    store: &GenerationStore,
    generation: GenerationId,
    now: DateTime<Utc>,
) -> Result<(), ApplyError> {
    mark(store, generation, now, true, None).map(drop)
}

/// The end of an observation period without a critical service in
/// `Failed` (§4.10): as [`mark_good`], but the review flag stays. Only a
/// human clears it: a tainted generation that ran quietly for half an hour
/// is still for a human to look at. A timer-driven caller, whose decision
/// is made outside the store's lock, uses [`mark_observed_if_current`].
///
/// # Errors
/// As [`mark_good`].
pub fn mark_observed(
    store: &GenerationStore,
    generation: GenerationId,
    now: DateTime<Utc>,
) -> Result<(), ApplyError> {
    mark(store, generation, now, false, None).map(drop)
}

/// [`mark_observed`], only while `generation` is current, checked under
/// the store's lock: andromedad's automatic mark decides outside the lock,
/// and a generation that stopped being current meanwhile (an apply or a
/// rollback in between) is not marked (#475 review). `Ok(false)` then:
/// nothing was read or written.
///
/// # Errors
/// As [`mark_good`].
pub fn mark_observed_if_current(
    store: &GenerationStore,
    generation: GenerationId,
    now: DateTime<Utc>,
) -> Result<bool, ApplyError> {
    mark(store, generation, now, false, Some(generation))
}

/// The mark, with the lock held; with `expected`, only while it is current
/// (`Ok(false)` otherwise, before anything is read).
fn mark(
    store: &GenerationStore,
    generation: GenerationId,
    now: DateTime<Utc>,
    reviewed: bool,
    expected: Option<GenerationId>,
) -> Result<bool, ApplyError> {
    let lock = store.lock()?;
    if let Some(expected) = expected
        && store.pointers()?.current != Some(expected)
    {
        return Ok(false);
    }
    let mut meta = known(store, &lock, generation)?;
    meta.marked_good_at = Some(meta.marked_good_at.unwrap_or(now));
    if reviewed {
        meta.tainted = false;
    }
    store.update_meta(&lock, &meta)?;
    if store.pointers()?.good.is_none_or(|good| good < generation) {
        store.set_good(&lock, generation)?;
    }
    Ok(true)
}

/// `pin` and `unpin`: a pinned generation is never pruned.
///
/// # Errors
/// `generation_unknown` when pinning one that does not exist, or the store
/// cannot be written. Unpinning one that is not pinned does nothing.
pub fn set_pin(
    store: &GenerationStore,
    generation: GenerationId,
    pinned: bool,
) -> Result<(), ApplyError> {
    let lock = store.lock()?;
    if pinned {
        known(store, &lock, generation)?;
    }
    let mut set = store.pointers()?.pinned;
    let changed = if pinned {
        set.insert(generation)
    } else {
        set.remove(&generation)
    };
    if changed {
        store.set_pinned(&lock, &set)?;
    }
    Ok(())
}

/// Where the current generation is in its observation period (§4.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    /// Marked good already, by hand or earlier.
    Good,
    /// Watched until `until`; then, without a critical service in `Failed`
    /// meanwhile, the daemon calls [`mark_observed`].
    Watching {
        generation: GenerationId,
        until: DateTime<Utc>,
    },
    /// The period is over: mark it observed unless a critical service
    /// failed.
    Due(GenerationId),
}

/// The observation state of `current`, with `harness.toml`'s
/// `[generations] auto_mark_good_after_minutes`. The period counts only
/// time the daemon ran: it starts when the generation was written, or when
/// this daemon started (`started_at`), whichever is later, so time switched
/// off does not count as time without failures.
///
/// # Errors
/// The store cannot be read or has no current generation.
pub fn observation(
    store: &GenerationStore,
    now: DateTime<Utc>,
    after_minutes: u32,
    started_at: DateTime<Utc>,
) -> Result<Observation, ApplyError> {
    let current = store
        .pointers()?
        .current
        .ok_or_else(|| StoreError::Invalid("no current generation".into()))?;
    let meta = store.meta(current)?;
    if meta.marked_good_at.is_some() {
        return Ok(Observation::Good);
    }
    let until = meta.created_at.max(started_at) + Duration::minutes(i64::from(after_minutes));
    Ok(if now >= until {
        Observation::Due(current)
    } else {
        Observation::Watching {
            generation: current,
            until,
        }
    })
}

/// What `kernel/safe-mode` (F07 §5.1, written by the daemon) says about a
/// fallback already tried.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SafeMode {
    /// `auto_rollback.attempted_for`: the generation a fallback was made
    /// for.
    pub attempted_for: Option<GenerationId>,
    /// `auto_rollback.result == "failed"`: the fallback did not help (its
    /// verification failed). F07 §4.3 step 3: stay in safe mode.
    pub failed: bool,
}

/// What the fallback at start did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fallback {
    /// The last run did not end with a critical service failing.
    NotNeeded,
    /// `current` is marked good: falling back would not help (F07's safe
    /// mode takes over).
    CurrentIsGood,
    /// No generation was ever marked good.
    NoGood,
    /// A fallback was already tried for `current`, or it failed, or
    /// `current` is itself a fallback to `good`: F07 tries once, then the
    /// service stays `Failed` for the operator.
    AlreadyFellBack,
    /// `good` was activated again as a new generation. The daemon records
    /// `auto_rollback.attempted_for = previous` in `kernel/safe-mode`, then
    /// verifies.
    RolledBack(Box<Applied>),
    /// Going back to `good` needs a person (§4.10, owner's decision via the
    /// coordinator, 2026-12-06): a generation it would undo was proposed
    /// by an operator or the host, or the change back is not one T02 lets
    /// the `system` make unasked. The daemon stays in safe mode and raises
    /// a pending item saying `why`.
    NeedsPerson { good: GenerationId, why: String },
}

/// Whether T02 would let the `system` make a change unasked (§4.10): the
/// daemon runs V5–V12 on `proposal` (a `rollback_to` from the `system`,
/// staged and classified by T08-5) and asks the policy engine. Anything
/// but an outright allow is `false`.
pub trait FallbackGate {
    fn auto_allowed(&self, proposal: &mut Proposal) -> bool;
}

/// At start (§4.10, F07 §4.1, §4.3): when the daemon found a critical
/// service failing (`safe_mode`: the safe-mode marker, or three starts of
/// the same generation that did not finish) and `current` is not marked
/// good, activate the `good` generation again: a rollback with proposer
/// `system` that leaves packages alone. Once per generation: not again for
/// one a fallback was already made for, nor after a fallback failed.
///
/// Only without a person (owner's decision via the coordinator,
/// 2026-12-06): every generation it would undo (those after `good` on
/// `current`'s line) was proposed by the harness (LISA, drift) or the
/// system, and `gate` says T02 would let the `system` make the change back
/// unasked. Otherwise nothing changes: [`Fallback::NeedsPerson`].
///
/// Every decision here is about the `current` it read, outside the store's
/// lock, so the rollback is made only while that generation is still
/// current (#467 review; Track B, 2026-12-14): another activation between
/// the reads and the rollback's lock (the start verification's own
/// rollback, say) makes it `generation_conflict`, and nothing is made.
///
/// # Errors
/// As [`rollback`]. `drift_pending` means LISA wrote tracked content the
/// drift scan (T08-13) has not handled: the daemon runs it, then tries
/// again. `generation_conflict`: `current` moved meanwhile.
pub fn fallback_at_start(
    store: &GenerationStore,
    layout: &ApplyLayout,
    safe_mode: Option<&SafeMode>,
    now: DateTime<Utc>,
    gate: &dyn FallbackGate,
) -> Result<Fallback, ApplyError> {
    let Some(safe_mode) = safe_mode else {
        return Ok(Fallback::NotNeeded);
    };
    let pointers = store.pointers()?;
    let current = pointers
        .current
        .ok_or_else(|| StoreError::Invalid("no current generation".into()))?;
    let meta = store.meta(current)?;
    if meta.marked_good_at.is_some() {
        return Ok(Fallback::CurrentIsGood);
    }
    let Some(good) = pointers.good.filter(|g| *g != current) else {
        return Ok(Fallback::NoGood);
    };
    if safe_mode.failed
        || safe_mode.attempted_for == Some(current)
        || meta.source == (Source::Rollback { to: good })
    {
        return Ok(Fallback::AlreadyFellBack);
    }
    let needs_person = |why: String| Ok(Fallback::NeedsPerson { good, why });
    // The generations the fallback undoes: `current`'s line back to `good`.
    let mut at = Some(current);
    while let Some(generation) = at.filter(|g| *g > good) {
        // One that cannot be read (pruned, damaged) cannot be shown to be
        // the harness's: a person decides (#244 review NOTE).
        let undone = match store.meta(generation) {
            Ok(meta) => meta,
            Err(err) => {
                return needs_person(format!(
                    "generation {generation} on the way back cannot be read: {err}"
                ));
            }
        };
        if !matches!(undone.proposer.as_str(), "harness" | "system") {
            return needs_person(format!(
                "generation {generation} was proposed by the {}, and only a person undoes that",
                undone.proposer
            ));
        }
        at = undone.parent;
    }
    let request = ChangeRequest {
        base_generation: current,
        title: format!("fall back to generation {good}"),
        rationale: "a critical service failed at start (F07)".into(),
        session: None,
        operations: None,
        rollback_to: Some(good),
    };
    let mut back = match propose(store, &layout.view, &request, Submitter::System) {
        Ok(proposal) => proposal,
        Err(err) => return needs_person(format!("the change back could not be classified: {err}")),
    };
    if !gate.auto_allowed(&mut back) {
        return needs_person(
            "the change back is not one the system may make without asking (T02)".into(),
        );
    }
    // A fallback does not touch packages (T10: a rescue rollback leaves
    // them; F07 §4.4: packages never stop a start): the new generation's
    // `packages.toml` is the good one's, and what is installed stays until
    // the next change or `--apply-apt`. No package step runs, so the
    // journal holds no package report for a recovery to undo (#244
    // re-review).
    let applied = rollback_with(
        store,
        layout,
        &Rollback {
            to: good,
            proposer: "system",
            now,
        },
        Packages::Leave,
        Some(current),
    )?;
    Ok(Fallback::RolledBack(Box::new(applied)))
}
