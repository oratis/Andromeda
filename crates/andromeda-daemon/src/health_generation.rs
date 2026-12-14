//! `GET /v2/health`'s `generation` object and `status` (F06 §3.2, T04-12).
//!
//! - [`GenerationHealth`]: the current generation, the one `good` points
//!   at, the current one's review flag (`tainted`, T08 §4.9) and its
//!   recorded verification (`verify.ok`, whatever the generation's source:
//!   a change, a rollback, a factory update; `null` before one is
//!   recorded). A drift adoption verifies nothing, so one made on top of a
//!   generation whose verification failed (any source) reports that
//!   failure (`drift::failed_in_force`): the failed one is still in force.
//!   Generation numbers and flags only: no change contents and no failure
//!   details, so `viewer` and `tool` get the same object (F06 §3.7).
//! - [`GenerationView`]: the object read from the store on a blocking
//!   thread, kept for [`GENERATION_TTL`] or until the kernel names another
//!   generation (`BootContext::set_generation`: an activation, a rollback, a
//!   drift adoption), so the handler reads the store at most once a TTL. A
//!   read that fails gives `None` (`generation: null`), never an error.
//! - [`status`]: F06 §3.2's precedence. A current generation whose
//!   verification failed (`current_verified == false`) makes it `degraded`:
//!   T04-12's needs-a-person state while the kernel serves (no safe-mode
//!   marker, no automatic rollback, T04 §4.6), cleared when another
//!   generation becomes current. `null` does not degrade: it is the normal
//!   state between an activation and its verification.

use std::sync::Arc;
use std::time::Duration;

use andromeda_core::{GenerationId, Paths};
use andromeda_harness::store::GenerationStore;
use serde::Serialize;

use crate::kernel::BootContext;

/// How long the object is kept when the kernel names the same generation.
pub const GENERATION_TTL: Duration = Duration::from_secs(2);

/// F06 §3.2's `generation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GenerationHealth {
    pub current: GenerationId,
    pub good: Option<GenerationId>,
    /// The current generation's review flag (T08 §4.9).
    pub current_tainted: bool,
    /// The current generation's recorded verification, whatever its
    /// source; `false` too while a failed generation is in force under
    /// drift adoptions; `None` before one is recorded.
    pub current_verified: Option<bool>,
}

/// [`GenerationHealth`] as the store has it now; `None` without a current
/// generation.
///
/// # Errors
/// The store cannot be read.
pub fn read(store: &GenerationStore) -> Result<Option<GenerationHealth>, String> {
    let pointers = store.pointers().map_err(|e| e.to_string())?;
    let Some(current) = pointers.current else {
        return Ok(None);
    };
    let meta = store.meta(current).map_err(|e| e.to_string())?;
    let recorded = meta.verify.as_ref().map(|v| v.ok);
    // Drift adoptions over a failed generation: it is still in force.
    let current_verified =
        if recorded == Some(false) || crate::drift::failed_in_force(store)?.is_some() {
            Some(false)
        } else {
            recorded
        };
    Ok(Some(GenerationHealth {
        current,
        good: pointers.good,
        current_tainted: meta.tainted,
        current_verified,
    }))
}

struct Cached {
    at: tokio::time::Instant,
    named: GenerationId,
    value: Option<GenerationHealth>,
}

/// The object for the handler, read at most once a [`GENERATION_TTL`] or
/// when the kernel names another generation.
pub struct GenerationView {
    paths: Paths,
    context: Arc<BootContext>,
    ttl: Duration,
    cache: tokio::sync::Mutex<Option<Cached>>,
}

impl std::fmt::Debug for GenerationView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerationView").finish_non_exhaustive()
    }
}

impl GenerationView {
    #[must_use]
    pub fn new(paths: Paths, context: Arc<BootContext>) -> Self {
        Self {
            paths,
            context,
            ttl: GENERATION_TTL,
            cache: tokio::sync::Mutex::new(None),
        }
    }

    /// Re-read at most once a `ttl` instead of [`GENERATION_TTL`] (tests).
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// The object now; `None` when the store cannot be read (logged).
    pub async fn get(&self) -> Option<GenerationHealth> {
        use andromeda_runtime::sessions::KernelContext as _;
        let named = self.context.snapshot().generation;
        let mut cache = self.cache.lock().await;
        if let Some(c) = cache.as_ref()
            && c.named == named
            && c.at.elapsed() < self.ttl
        {
            return c.value;
        }
        let dir = self.paths.generations_dir();
        let value = match tokio::task::spawn_blocking(move || {
            GenerationStore::open(&dir)
                .map_err(|e| e.to_string())
                .and_then(|store| read(&store))
        })
        .await
        {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                tracing::warn!(%error, "health: the generation store cannot be read");
                None
            }
            Err(error) => {
                tracing::warn!(%error, "health: the generation store was not read");
                None
            }
        };
        *cache = Some(Cached {
            at: tokio::time::Instant::now(),
            named,
            value,
        });
        value
    }
}

/// What F06 §3.2's `status` is decided from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)] // one flag per F06 condition
pub struct StatusFacts {
    pub stopped: bool,
    pub audit_writable: bool,
    pub safe_mode: bool,
    /// A startup step is not run (`PENDING_STEPS`).
    pub steps_pending: bool,
    pub executor_open: bool,
    /// A drift escalation (T08 §4.9).
    pub drift_escalated: bool,
    /// `generation.current_verified`; `None` when there is no `generation`.
    pub current_verified: Option<bool>,
}

/// F06 §3.2's `status`, the first that holds: `stopped`,
/// `audit_unwritable`, `safe_mode`, `degraded` (a step pending, the
/// executor service not open, drift escalated, or the current
/// generation's verification failed), `ok`. A verification not recorded
/// yet does not degrade.
#[must_use]
pub fn status(f: &StatusFacts) -> &'static str {
    if f.stopped {
        "stopped"
    } else if !f.audit_writable {
        "audit_unwritable"
    } else if f.safe_mode {
        "safe_mode"
    } else if f.steps_pending
        || !f.executor_open
        || f.drift_escalated
        || f.current_verified == Some(false)
    {
        "degraded"
    } else {
        "ok"
    }
}
