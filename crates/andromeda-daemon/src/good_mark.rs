//! The automatic "good" mark (T08 §4.10, F07 §3.2; release item 50,
//! coordinator 2026-12-14): `generations/good` moves by itself once the
//! current generation has run healthy for `harness.toml`'s
//! `[generations] auto_mark_good_after_minutes` (default 30), so
//! `rescue rollback --last-good` and the start's fallback aim at a
//! generation that ran, not at a stale mark.
//!
//! - [`Observer`] decides, from [`Facts`] and the clocks the caller
//!   passes (tests pass their own). The window runs while every condition
//!   holds: the current generation is verified (`current_verified: true`,
//!   not `null` or `false`), `GET /v2/health`'s status is `ok` (not
//!   `degraded`, `safe_mode`, `stopped` or `audit_unwritable`), no
//!   activation journal is pending, the services are started and every
//!   critical one has reported `Ready` (not `Failed`, a crash loop: F07
//!   §3.3; nor starting, backing off, stopped or unknown), and none of them
//!   has started again since the window began (a restart between two
//!   looks: the critical services' `ready_at`, [`Facts::critical_starts`],
//!   changed; a service added to or removed from the critical set counts
//!   too). One that fails starts the window again, as another current
//!   generation does, and so does a look that cannot be made. A generation marked good already, by
//!   hand or before, is left as it is.
//! - The window is measured on the monotonic clock
//!   ([`tokio::time::Instant`]): a suspend or a wall-clock jump does not
//!   count as healthy time. The wall clock only dates the record
//!   (`observed_since`, `observed_until`).
//! - A generation drift adoption made is never marked (it records no
//!   verification, so `current_verified` is never `true`): `good` stays at
//!   the last verified change (T08 §4.10).
//! - The observer lives in memory for andromedad's run ([`GoodMark`]):
//!   every start of andromedad starts the window again, so time switched
//!   off or a crash never counts as healthy time (T08-11's `observation`
//!   counts from the later of the generation's writing and the start for
//!   the same reason).
//! - Once due, the generation must still be current (read again; a
//!   generation an apply or a rollback replaced since the look is skipped,
//!   with no record). Then `generation.marked_good` is audited first (`by:
//!   "system"`, `reviewed: false`, the observed window), then T08-11's
//!   `mark_observed_if_current` records it, checking under the store's
//!   lock that it is still current: it keeps the review flag (only a person
//!   clears it, §4.9) and never moves `good` back to an older generation
//!   than the one marked already. Should the current generation move
//!   between the record and the mark, the mark is skipped and a warning
//!   logged: the record stands for a mark that was not made, the known
//!   trade-off of auditing first (#475 review).
//!
//! `Booted::serve` looks every [`TICK`]; `Booted::observe_good` is one
//! look.

use std::sync::{Mutex, PoisonError};

use andromeda_core::{GenerationId, Paths, Principal};
use andromeda_harness::store::GenerationStore;
use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use tokio::time::Instant;

/// How often `Booted::serve` looks.
pub const TICK: std::time::Duration = std::time::Duration::from_secs(60);

/// `auto_mark_good_after_minutes` when `harness.toml` cannot be read
/// (T08 §4.10's default).
pub const DEFAULT_WINDOW_MINUTES: u32 = 30;

/// What one look found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // one flag per condition
pub struct Facts {
    /// The current generation.
    pub current: GenerationId,
    /// It has `marked_good_at` already.
    pub marked_good: bool,
    /// Its review flag (T08 §4.9), kept by the mark.
    pub tainted: bool,
    /// `GET /v2/health`'s `generation.current_verified` for it.
    pub current_verified: Option<bool>,
    /// `GET /v2/health`'s `status`.
    pub status: &'static str,
    /// An activation's journal is pending under `changes/`.
    pub journal_pending: bool,
    /// The services are started (the supervisor runs, step 13).
    pub services_started: bool,
    /// A critical service is `Failed`.
    pub critical_failed: bool,
    /// Every critical service has reported `Ready`.
    pub critical_ready: bool,
    /// A digest of the critical services' names and latest `ready_at`
    /// ([`critical_starts`]): it changes whenever one is `Ready` again
    /// (`ready_at` is set anew on every `Ready`), or the set changes.
    pub critical_starts: u64,
}

/// [`Facts::critical_starts`] of `(name, ready_at)` for each critical
/// service, in any order: the same set gives the same digest within a run
/// of andromedad (fixed-key `DefaultHasher`), which is all it is compared
/// within.
#[must_use]
pub fn critical_starts<'a>(
    services: impl IntoIterator<Item = (&'a str, Option<DateTime<Utc>>)>,
) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let sorted: std::collections::BTreeMap<&str, Option<DateTime<Utc>>> =
        services.into_iter().collect();
    let mut hasher = std::hash::DefaultHasher::new();
    sorted.hash(&mut hasher);
    hasher.finish()
}

impl Facts {
    /// Why the window cannot run now; `None` when everything holds.
    #[must_use]
    pub fn interrupted(&self) -> Option<&'static str> {
        if self.current_verified != Some(true) {
            Some("not_verified")
        } else if self.status != "ok" {
            Some(self.status)
        } else if self.journal_pending {
            Some("journal_pending")
        } else if !self.services_started {
            Some("services_not_started")
        } else if self.critical_failed {
            Some("critical_failed")
        } else if !self.critical_ready {
            Some("critical_not_ready")
        } else {
            None
        }
    }
}

/// What [`Observer::tick`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tick {
    /// The current generation is marked good already.
    Good,
    /// A condition does not hold (why): the window starts again.
    Interrupted(&'static str),
    /// Healthy since `since`; due at `until`.
    Watching {
        generation: GenerationId,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
    },
    /// Healthy for the whole window since `since`: mark it.
    Due {
        generation: GenerationId,
        since: DateTime<Utc>,
    },
    /// Due, but `generation` was no longer current when it was to be
    /// marked (`current` is): nothing marked, the window starts again.
    /// `audited`: it moved after the record was written, so the record
    /// stands for a mark that was not made (the audit-first trade-off).
    Skipped {
        generation: GenerationId,
        current: Option<GenerationId>,
        audited: bool,
    },
}

/// Since when the current generation has run healthy, in this run of
/// andromedad: on the wall clock (for the record) and the monotonic clock
/// (for the window), with the critical services' starts then.
#[derive(Debug, Default)]
pub struct Observer {
    since: Option<(GenerationId, DateTime<Utc>, Instant, u64)>,
}

impl Observer {
    /// One look at `now` (wall clock) and `mono` (monotonic), with a window
    /// of `window`, measured on the monotonic clock.
    pub fn tick(
        &mut self,
        facts: &Facts,
        now: DateTime<Utc>,
        mono: Instant,
        window: Duration,
    ) -> Tick {
        if facts.marked_good {
            self.since = None;
            return Tick::Good;
        }
        if let Some(why) = facts.interrupted() {
            self.since = None;
            return Tick::Interrupted(why);
        }
        let (since, since_mono) = match self.since {
            // A critical service started again since the window began: a
            // restart between two looks is not "always healthy" (T08
            // §4.10), however quick (#475 re-review).
            Some((generation, _, _, starts))
                if generation == facts.current && starts != facts.critical_starts =>
            {
                self.since = None;
                return Tick::Interrupted("critical_restarted");
            }
            Some((generation, since, since_mono, _)) if generation == facts.current => {
                (since, since_mono)
            }
            _ => {
                self.since = Some((facts.current, now, mono, facts.critical_starts));
                (now, mono)
            }
        };
        let healthy_for = mono.saturating_duration_since(since_mono);
        if healthy_for >= window.to_std().unwrap_or_default() {
            Tick::Due {
                generation: facts.current,
                since,
            }
        } else {
            Tick::Watching {
                generation: facts.current,
                since,
                until: since + window,
            }
        }
    }

    /// The window starts again: a look that could not be made, or a mark
    /// skipped because the current generation moved.
    pub fn interrupt(&mut self) {
        self.since = None;
    }
}

/// The window: `[generations] auto_mark_good_after_minutes` of the
/// `harness.toml` in force, [`DEFAULT_WINDOW_MINUTES`] when it cannot be
/// read (at least a minute).
#[must_use]
pub fn window(paths: &Paths) -> Duration {
    let path = paths.harness_view().join("harness.toml");
    let minutes = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| andromeda_harness::HarnessToml::parse(&text, true).ok())
        .map_or(DEFAULT_WINDOW_MINUTES, |(toml, _)| {
            toml.generations.auto_mark_good_after_minutes
        });
    Duration::minutes(i64::from(minutes.max(1)))
}

/// Whether an activation's journal is pending under `changes/`. One that
/// cannot be told (the directory unreadable) counts as pending: no mark on
/// an unknown (ADR 0007).
#[must_use]
pub fn journal_pending(paths: &Paths) -> bool {
    let changes = paths.changes_dir();
    let entries = match std::fs::read_dir(&changes) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    entries.into_iter().any(|entry| {
        entry.map_or(true, |entry| {
            match entry
                .path()
                .join(andromeda_harness::apply::JOURNAL)
                .try_exists()
            {
                Ok(exists) => exists,
                // A file beside the change directories holds no journal.
                Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => false,
                Err(_) => true,
            }
        })
    })
}

/// The observer for andromedad's run, and the mark.
#[derive(Debug, Default)]
pub struct GoodMark {
    observer: Mutex<Observer>,
}

impl GoodMark {
    /// The window starts again: the look could not be made.
    pub fn interrupt(&self) {
        self.observer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .interrupt();
    }

    /// One look at `now` and `mono`: when the window is over and the
    /// generation still current, audit `generation.marked_good`, then
    /// record the mark (T08-11's `mark_observed_if_current`). A record that
    /// cannot be written leaves the generation unmarked, for the next look.
    ///
    /// # Errors
    /// The store could not be read, the record not audited, or the mark
    /// not recorded.
    pub async fn observe(
        &self,
        facts: Facts,
        clock: (DateTime<Utc>, Instant),
        window: Duration,
        store: &GenerationStore,
        audit: &AuditLog,
    ) -> Result<Tick, String> {
        self.observe_with(facts, clock, window, store, audit, || {})
            .await
    }

    /// [`GoodMark::observe`], running `after_audit` between the record and
    /// the mark: the seam where a test moves the current generation.
    ///
    /// # Errors
    /// As [`GoodMark::observe`].
    pub async fn observe_with(
        &self,
        facts: Facts,
        (now, mono): (DateTime<Utc>, Instant),
        window: Duration,
        store: &GenerationStore,
        audit: &AuditLog,
        after_audit: impl FnOnce() + Send,
    ) -> Result<Tick, String> {
        let tick = self
            .observer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .tick(&facts, now, mono, window);
        let Tick::Due { generation, since } = tick else {
            return Ok(tick);
        };
        // The look decided on `generation`; an apply or a rollback may have
        // replaced it since. Read again before anything is recorded.
        let current = {
            let store = store.clone();
            tokio::task::spawn_blocking(move || store.pointers().map(|p| p.current))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("the store could not be read: {e}"))?
        };
        if current != Some(generation) {
            self.interrupt();
            tracing::info!(%generation, ?current, "the generation due for its good mark is no longer current: not marked");
            return Ok(Tick::Skipped {
                generation,
                current,
                audited: false,
            });
        }
        let mut event = AuditEvent::new(
            "generation.marked_good",
            Principal::Kernel,
            format!(
                "generation {generation} marked good: it ran healthy for {} minutes",
                window.num_minutes()
            ),
        );
        event.generation = Some(generation);
        event.data = json!({
            "generation": generation,
            "by": "system",
            "reviewed": false,
            "was_tainted": facts.tainted,
            "verified": true,
            "observed_since": since,
            "observed_until": now,
            "window_minutes": window.num_minutes(),
        });
        let seq = audit
            .append(event, Durability::Sync, now)
            .await
            .map_err(|e| format!("generation.marked_good could not be audited: {e}"))?;
        after_audit();
        let store = store.clone();
        let (marked, current) = tokio::task::spawn_blocking(move || {
            let marked =
                andromeda_harness::apply::mark_observed_if_current(&store, generation, now)?;
            Ok::<_, andromeda_harness::apply::ApplyError>((
                marked,
                store.pointers().ok().and_then(|p| p.current),
            ))
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("the mark could not be recorded: {e}"))?;
        if !marked {
            self.interrupt();
            tracing::warn!(%generation, ?current, seq, "generation.marked_good was audited, but the current generation moved before the mark: not marked, the record stands for a mark that was not made (audit first)");
            return Ok(Tick::Skipped {
                generation,
                current,
                audited: true,
            });
        }
        tracing::info!(%generation, %since, "the current generation ran healthy for its window: marked good");
        Ok(tick)
    }
}
