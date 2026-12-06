//! Rollback, pinning, marking good, the observation period and the
//! fallback at start (T08 §4.10, T08-11).
//!
//! A rollback never moves `current` backwards: it writes generation N+1
//! whose overlay is that of the target, with the factory layer installed
//! now, and activates it like any change (§4.8 steps 4–7; verification is
//! T08-9's). Generation numbers only grow, so history stays complete.

use andromeda_core::{ChangeId, GenerationId};
use chrono::{DateTime, Duration, Utc};

use super::{Applied, ApplyError, ApplyLayout, Current, PackageStep, activate_new};
use crate::store::{GenerationStore, Manifest, Meta, Source, StoreError};

/// `POST /v2/generations/rollback` (operator, host) and the fallback at
/// start.
#[derive(Debug, Clone, Copy)]
pub struct Rollback<'a> {
    pub to: GenerationId,
    /// `operator`, `host` or `system` (the fallback at start).
    pub proposer: &'a str,
    pub now: DateTime<Utc>,
}

fn known(store: &GenerationStore, generation: GenerationId) -> Result<(), ApplyError> {
    match store.meta(generation) {
        Ok(_) => Ok(()),
        Err(StoreError::NotFound(_)) => Err(ApplyError::UnknownGeneration(generation)),
        Err(err) => Err(err.into()),
    }
}

/// Make the content of `rollback.to` current again as generation N+1.
///
/// # Errors
/// `generation_unknown` when the target does not exist (or was pruned),
/// `nothing_to_roll_back` when it is current, a corrupt target, and the
/// errors of an activation ([`super::apply`]).
pub fn rollback(
    store: &GenerationStore,
    layout: &ApplyLayout,
    rollback: &Rollback<'_>,
    packages: &dyn PackageStep,
) -> Result<Applied, ApplyError> {
    known(store, rollback.to)?;
    let lock = store.lock()?;
    let current = store
        .pointers()?
        .current
        .ok_or_else(|| StoreError::Invalid("no current generation".into()))?;
    if current == rollback.to {
        return Err(ApplyError::NothingToRollBack(current));
    }
    // A target whose objects do not match is corrupt and cannot be used
    // (§4.12).
    store.check(rollback.to)?;
    let base = store.manifest(current)?;
    let target = store.manifest(rollback.to)?;
    let generation = store.next_id()?;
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
        tainted: false,
        classification: None,
        title: format!("roll back to generation {}", rollback.to),
        verify: None,
        factory_conflicts: Vec::new(),
        marked_good_at: None,
    };
    activate_new(
        &Current {
            store,
            lock: &lock,
            layout,
            generation: current,
            manifest: &base,
        },
        &ChangeId::new(),
        &manifest,
        &meta,
        packages,
    )
}

/// `POST /v2/generations/{n}/mark-good`, and the end of an observation
/// period: record when, clear the review flag (§4.9), and move `good` to
/// `generation` unless a newer one is good already.
///
/// # Errors
/// `generation_unknown`, or the store cannot be written.
pub fn mark_good(
    store: &GenerationStore,
    generation: GenerationId,
    now: DateTime<Utc>,
) -> Result<(), ApplyError> {
    known(store, generation)?;
    let lock = store.lock()?;
    let mut meta = store.meta(generation)?;
    meta.marked_good_at = Some(meta.marked_good_at.unwrap_or(now));
    meta.tainted = false;
    store.update_meta(&lock, &meta)?;
    if store.pointers()?.good.is_none_or(|good| good < generation) {
        store.set_good(&lock, generation)?;
    }
    Ok(())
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
    if pinned {
        known(store, generation)?;
    }
    let lock = store.lock()?;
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
    /// meanwhile, the daemon calls [`mark_good`].
    Watching {
        generation: GenerationId,
        until: DateTime<Utc>,
    },
    /// The period is over: mark it good unless a critical service failed.
    Due(GenerationId),
}

/// The observation state of `current`, with `harness.toml`'s
/// `[generations] auto_mark_good_after_minutes`. The period starts when the
/// generation was written (it becomes current moments later).
///
/// # Errors
/// The store cannot be read or has no current generation.
pub fn observation(
    store: &GenerationStore,
    now: DateTime<Utc>,
    after_minutes: u32,
) -> Result<Observation, ApplyError> {
    let current = store
        .pointers()?
        .current
        .ok_or_else(|| StoreError::Invalid("no current generation".into()))?;
    let meta = store.meta(current)?;
    if meta.marked_good_at.is_some() {
        return Ok(Observation::Good);
    }
    let until = meta.created_at + Duration::minutes(i64::from(after_minutes));
    Ok(if now >= until {
        Observation::Due(current)
    } else {
        Observation::Watching {
            generation: current,
            until,
        }
    })
}

/// What the fallback at start did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fallback {
    /// The last run did not end in a crash loop of a critical service.
    NotNeeded,
    /// `current` is marked good: falling back would not help (F07's safe
    /// mode takes over).
    CurrentIsGood,
    /// No generation was ever marked good.
    NoGood,
    /// `current` is already a rollback to `good`: F07 tries once, then the
    /// service stays `Failed` for the operator. Falling back again at every
    /// start would only pile up generations.
    AlreadyFellBack,
    /// `good` was activated again as a new generation.
    RolledBack(Box<Applied>),
}

/// At start (§4.10): when the last run left a critical service in a crash
/// loop (`crash_loop`, T04's marker) and `current` is not marked good,
/// activate the `good` generation again (a rollback with proposer
/// `system`).
///
/// # Errors
/// As [`rollback`].
pub fn fallback_at_start(
    store: &GenerationStore,
    layout: &ApplyLayout,
    crash_loop: bool,
    now: DateTime<Utc>,
    packages: &dyn PackageStep,
) -> Result<Fallback, ApplyError> {
    if !crash_loop {
        return Ok(Fallback::NotNeeded);
    }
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
    if meta.source == (Source::Rollback { to: good }) {
        return Ok(Fallback::AlreadyFellBack);
    }
    let applied = rollback(
        store,
        layout,
        &Rollback {
            to: good,
            proposer: "system",
            now,
        },
        packages,
    )?;
    Ok(Fallback::RolledBack(Box::new(applied)))
}
