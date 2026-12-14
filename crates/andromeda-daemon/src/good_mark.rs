//! The automatic "good" mark (T08 §4.10, F07 §3.2; release item 50,
//! coordinator 2026-12-14): `generations/good` moves by itself once the
//! current generation has run healthy for `harness.toml`'s
//! `[generations] auto_mark_good_after_minutes` (default 30), so
//! `rescue rollback --last-good` and the start's fallback aim at a
//! generation that ran, not at a stale mark.
//!
//! - [`Observer`] decides, from [`Facts`] and a clock the caller passes
//!   (tests pass their own). The window runs while every condition holds:
//!   the current generation is verified (`current_verified: true`, not
//!   `null` or `false`), `GET /v2/health`'s status is `ok` (not
//!   `degraded`, `safe_mode`, `stopped` or `audit_unwritable`), no
//!   activation journal is pending, and no critical service is `Failed`
//!   (a crash loop: F07 §3.3). One that fails starts the window again, as
//!   another current generation does. A generation marked good already,
//!   by hand or before, is left as it is.
//! - The observer lives in memory for andromedad's run ([`GoodMark`]):
//!   every start of andromedad starts the window again, so time switched
//!   off or a crash never counts as healthy time (T08-11's `observation`
//!   counts from the later of the generation's writing and the start for
//!   the same reason).
//! - Once due, `generation.marked_good` is audited first (`by: "system"`,
//!   `reviewed: false`, the observed window), then T08-11's
//!   `mark_observed` records it: it keeps the review flag (only a person
//!   clears it, §4.9) and never moves `good` back to an older generation
//!   than the one marked already.
//!
//! `Booted::serve` looks every [`TICK`]; `Booted::observe_good` is one
//! look.

use std::sync::{Mutex, PoisonError};

use andromeda_core::{GenerationId, Paths, Principal};
use andromeda_harness::store::GenerationStore;
use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;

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
    /// A critical service is `Failed`.
    pub critical_failed: bool,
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
        } else if self.critical_failed {
            Some("critical_failed")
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
}

/// Since when the current generation has run healthy, in this run of
/// andromedad.
#[derive(Debug, Default)]
pub struct Observer {
    since: Option<(GenerationId, DateTime<Utc>)>,
}

impl Observer {
    /// One look at `now`, with a window of `window`.
    pub fn tick(&mut self, facts: &Facts, now: DateTime<Utc>, window: Duration) -> Tick {
        if facts.marked_good {
            self.since = None;
            return Tick::Good;
        }
        if let Some(why) = facts.interrupted() {
            self.since = None;
            return Tick::Interrupted(why);
        }
        let since = match self.since {
            Some((generation, since)) if generation == facts.current => since,
            _ => {
                self.since = Some((facts.current, now));
                now
            }
        };
        let until = since + window;
        if now >= until {
            Tick::Due {
                generation: facts.current,
                since,
            }
        } else {
            Tick::Watching {
                generation: facts.current,
                since,
                until,
            }
        }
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
            entry
                .path()
                .join(andromeda_harness::apply::JOURNAL)
                .exists()
        })
    })
}

/// The observer for andromedad's run, and the mark.
#[derive(Debug, Default)]
pub struct GoodMark {
    observer: Mutex<Observer>,
}

impl GoodMark {
    /// One look at `now`: when the window is over, audit
    /// `generation.marked_good`, then record the mark (T08-11's
    /// `mark_observed`). A record that cannot be written leaves the
    /// generation unmarked, for the next look.
    ///
    /// # Errors
    /// The record could not be audited, or the mark not recorded.
    pub async fn observe(
        &self,
        facts: Facts,
        now: DateTime<Utc>,
        window: Duration,
        store: &GenerationStore,
        audit: &AuditLog,
    ) -> Result<Tick, String> {
        let tick = self
            .observer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .tick(&facts, now, window);
        let Tick::Due { generation, since } = tick else {
            return Ok(tick);
        };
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
        audit
            .append(event, Durability::Sync, now)
            .await
            .map_err(|e| format!("generation.marked_good could not be audited: {e}"))?;
        let store = store.clone();
        tokio::task::spawn_blocking(move || {
            andromeda_harness::apply::mark_observed(&store, generation, now)
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("the mark could not be recorded: {e}"))?;
        tracing::info!(%generation, %since, "the current generation ran healthy for its window: marked good");
        Ok(tick)
    }
}
