//! T04-11's second half: the drift scan's wiring (T08 §4.9) and LISA's
//! preflight P2–P4 (T11 §4.2.4), over T08-13's `scan`, `revert`,
//! `remove_unnamed`, `repair_view`, `adopt` and `acknowledge`
//! (`andromeda_harness::apply`) and T11's `prepare_lisa_home`,
//! `materialize` and `materialize_skills` (`andromeda_lisa`).
//!
//! [`DriftGuard::before_lisa`] runs before every start of `lisa` (step 13,
//! through [`KernelPreflight`]); T04-9's scheduled runs call the same
//! preflight (`LisaPreflight::check`), so they get it too:
//! - **P2**: the structure directories and Ring 0 entries made and checked
//!   (owner, group, mode); one that belongs to someone else refuses the
//!   start (fatal);
//! - **P3**: Ring 0 rematerialized: the `andromeda` plugin rendered from
//!   the installed templates (`hooks.json` by the hook profile), the
//!   system skills, `config.env` and `.home/`. What differed is put back
//!   and audited `drift.reverted`; one that cannot be written refuses the
//!   start (fatal: LISA would run without the gate's hooks);
//! - **P4**: the drift check. Protected drift and names that are not
//!   UTF-8 are put back or removed, the view repaired, LISA's skill text
//!   adopted (tainted). A revert that fails, or a tree the kernel cannot
//!   walk (`lisa_tree_unsafe`), refuses the start as `drift_unreverted`
//!   (fatal, `andromeda rescue fix-perms`); a scan that stays truncated
//!   after a round without progress, or after [`P4_ROUNDS`], too. An
//!   apply in flight (`recovery_pending`) is a wait; another error of the
//!   store a counted failure.
//!
//! [`DriftGuard::watch`] scans while the daemon serves, every
//! `[drift] scan_interval_seconds` of the generation in force at the
//! start (the first scan at once, so a start that does not start `lisa`
//! is scanned too): the view repaired, protected drift reverted (audited,
//! and what was found proposed as a pending change of the kernel's own,
//! [`ChangeProposals`]),
//! names that are not UTF-8 removed, skill text adopted after it has been
//! left alone [`COALESCE`]. A revert that fails, a view the kernel cannot
//! repair, or a truncated scan escalates
//! ([`Escalation`]: audited, `GET /v2/health` at most `degraded`) until a
//! scan that looks at everything and fails at nothing. A truncated scan
//! that made progress is followed by another at once.
//!
//! One pass at a time ([`DriftGuard`] holds a lock across a pass); the
//! harness's calls take the store's lock themselves. Blocking work runs
//! on blocking threads.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use andromeda_core::{ChangeId, GenerationId, Paths, Principal};
use andromeda_harness::apply::{
    self, Adopted, ApplyError, ApplyLayout, Found, Groups, Reverted, Reverts, UnnamedEntry,
};
use andromeda_harness::change::{
    ChangeRequest, MAX_OPERATIONS, MAX_RATIONALE_CHARS, Submitter, WireOp,
};
use andromeda_harness::store::{GenerationStore, Source};
use andromeda_harness::view::ViewDamage;
use andromeda_lisa::{Owners, P3Inputs};
use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::kernel::BootContext;
use crate::supervisor::{BoxFut, RequestError};

/// Skill text is adopted once it has been left alone this long (T08 §4.9:
/// 10 s of coalescing).
pub const COALESCE: Duration = Duration::from_secs(10);
/// P4's rounds while a scan stays truncated (T08 §4.9, #250 re-review).
pub const P4_ROUNDS: usize = 8;
/// The reason `lisa` does not start when P4 cannot put the tree back.
pub const DRIFT_UNREVERTED: &str = "drift_unreverted";
/// The scan interval when the generation's `harness.toml` cannot be read.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(30);
/// Skill text a drift scan adopts is tainted: the kernel cannot tell which
/// sessions wrote it (T08 §4.9; as #336's fallback and step 8 do).
pub const ADOPTED_TAINTED: bool = true;
/// The escalation's code when P4 ran out of rounds while every round put
/// something back (#372 review minor 4).
pub const SCAN_NOT_CONVERGING: &str = "scan_not_converging";
/// Why skill text is not adopted while a generation whose verification
/// failed is in force, whatever its source (#372 review blocker 1, #385
/// review).
pub const CURRENT_UNVERIFIED: &str = "current_unverified";
/// Why skill text is not adopted over a generation the start has yet to
/// verify (release item 17): a change's or a factory update's with no
/// verification result (`Meta::needs_start_verify`).
pub const VERIFY_PENDING: &str = "verify_pending";
/// How many paths a revert's pending change names in its rationale.
const NAMED_PATHS: usize = 20;

/// `[drift] scan_interval_seconds` of the generation in force (its
/// `harness.toml` in the view); [`DEFAULT_INTERVAL`] when it has none or
/// it cannot be read (step 8 refuses one that does not validate).
#[must_use]
pub fn interval(paths: &Paths) -> Duration {
    let path = paths.harness_view().join("harness.toml");
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| andromeda_harness::HarnessToml::parse(&text, true).ok())
        .map_or(DEFAULT_INTERVAL, |(toml, _)| {
            Duration::from_secs(u64::from(toml.drift.scan_interval_seconds.max(1)))
        })
}

/// Where the content a revert found goes: a pending change for a person
/// (T08-7), based on the generation in force once the round is done,
/// proposer `system`, tainted (T08 §4.9). [`DriftGuard`] calls it on a
/// task of its own (at most [`MAX_OPERATIONS`] operations a call), so a
/// scan never waits for it, and waits for those tasks at shutdown.
pub trait DriftProposals: Send + Sync + 'static {
    /// Submit, and wait until the change is recorded or refused.
    ///
    /// # Errors
    /// The change could not be submitted.
    fn propose(
        &self,
        base: GenerationId,
        operations: Vec<WireOp>,
    ) -> BoxFut<'_, Result<(), String>>;

    /// An adoption made `generation` current: the changes that waited on
    /// the one before can no longer be applied, and end. Best effort (what
    /// fails is logged, and the changes' upkeep tries again); called as
    /// [`Self::propose`] is.
    fn adopted(&self, generation: GenerationId) -> BoxFut<'_, ()>;
}

/// The title of a drift revert's pending change.
pub const PROPOSAL_TITLE: &str = "Content written outside the pipeline, reverted by the drift scan";

/// The rationale of a revert's pending change: the paths, at most
/// [`NAMED_PATHS`] of them and how many more, within
/// [`MAX_RATIONALE_CHARS`] (T08-5 refuses a longer one, #372 review).
#[must_use]
pub fn proposal_rationale(paths: &[String]) -> String {
    const HEAD: &str =
        "andromedad put back what was written outside the change pipeline (T08 §4.9): ";
    const TAIL: &str = ". Approving this change makes that content the generation's.";
    let compose = |named: &[&str], more: usize| {
        let rest = if named.is_empty() {
            format!("{more} paths")
        } else if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        format!("{HEAD}{}{rest}{TAIL}", named.join(", "))
    };
    // As many names as fit with the count of the rest.
    let mut named: Vec<&str> = Vec::new();
    for path in paths.iter().take(NAMED_PATHS) {
        let mut next = named.clone();
        next.push(path);
        let more = paths.len() - next.len();
        if compose(&next, more).chars().count() > MAX_RATIONALE_CHARS {
            break;
        }
        named = next;
    }
    let text = compose(&named, paths.len() - named.len());
    if text.chars().count() <= MAX_RATIONALE_CHARS {
        return text;
    }
    let mut cut: String = text.chars().take(MAX_RATIONALE_CHARS - 1).collect();
    cut.push('…');
    cut
}

/// What a drift revert found, proposed as a pending change of the kernel's
/// own (T08 §4.9): `Submitter::System`, no session. T08-7's `KernelJudge`
/// counts the kernel's own change as tainted (T02 §4.10) and always asks a
/// person (a Ring 2 change too, #372 review). It is staged as `POST
/// /v2/changes` stages one (`change_routes::stage`: `admit`, T08-5, T08-6,
/// T08-12, `ChangeService::submit`), under the same staging lock, on a task
/// of its own so that nothing cuts it short between `admit` and the record
/// (as `submit` does): what cannot be proposed (the pending cap full, the
/// base no longer current, a path T08-5 refuses) is logged and audited
/// (`drift.reverted` with `proposed: false`).
#[derive(Clone)]
pub struct ChangeProposals {
    pub changes: crate::change_routes::ChangesState,
    pub audit: AuditLog,
}

impl std::fmt::Debug for ChangeProposals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeProposals").finish_non_exhaustive()
    }
}

impl ChangeProposals {
    /// Stage the change and wait for what it came to: the change id, or
    /// why it was not proposed (already logged and audited). A refused
    /// proposal leaves two records: its own `change.refused` (written by
    /// `stage` before it answers, release item 53) and this scan's
    /// `drift.reverted` with `proposed: false` (what was put back).
    async fn submit(
        &self,
        base: GenerationId,
        operations: Vec<WireOp>,
    ) -> Result<ChangeId, String> {
        use crate::change_routes::{Staged, stage};
        let paths: Vec<String> = operations.iter().map(|op| op.path().to_owned()).collect();
        let request = ChangeRequest {
            base_generation: base,
            title: PROPOSAL_TITLE.into(),
            rationale: proposal_rationale(&paths),
            session: None,
            operations: Some(operations),
            rollback_to: None,
        };
        let changes = self.changes.clone();
        let staged = tokio::spawn(async move {
            let _staging = Arc::clone(&changes.staging).lock_owned().await;
            stage(&changes, request, Submitter::System).await
        })
        .await;
        let staged = match staged {
            Ok(staged) => staged,
            Err(e) => crate::change_routes::Staged::Failed(e),
        };
        let (code, why) = match staged {
            Staged::Recorded(rec) => {
                tracing::info!(change = %rec.id, state = rec.state.as_str(), "what a drift revert found is proposed");
                return Ok(rec.id);
            }
            Staged::Refused(e) => (e.wire().1.to_owned(), e.to_string()),
            Staged::Invalid(e) => (e.code().to_owned(), e.to_string()),
            Staged::Failed(e) => ("internal".to_owned(), e.to_string()),
        };
        tracing::warn!(%code, error = %why, "what a drift revert found is not proposed");
        let mut event = AuditEvent::new(
            "drift.reverted",
            Principal::Kernel,
            format!("what the drift scan put back is not proposed: {why}"),
        );
        event.generation = Some(base);
        event.data = json!({"paths": paths, "proposed": false, "code": code, "why": why});
        if let Err(error) = self.audit.append(event, Durability::Sync, Utc::now()).await {
            tracing::error!(%error, "a drift record could not be audited");
        }
        Err(why)
    }
}

impl DriftProposals for ChangeProposals {
    fn propose(
        &self,
        base: GenerationId,
        operations: Vec<WireOp>,
    ) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move { self.submit(base, operations).await.map(|_| ()) })
    }

    fn adopted(&self, generation: GenerationId) -> BoxFut<'_, ()> {
        Box::pin(async move {
            let service = &self.changes.service;
            if let Err(error) = service.supersede(generation, Utc::now()).await {
                tracing::warn!(%error, "changes on an older generation are not all superseded yet");
            }
        })
    }
}

/// A drift escalation in force (T08 §4.9): what could not be put back or
/// was not looked at, since when. `GET /v2/health` is at most `degraded`
/// while there is one, and shows only its flag, counts and `since` (F06
/// §3.2: the paths stay in the audit). Set by a scan that fails or is
/// truncated (`since` kept while it lasts); cleared only by a scan that
/// looks at everything and fails at nothing, whatever becomes of the
/// pending revert change; a scan that errors leaves it as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Escalation {
    pub since: DateTime<Utc>,
    /// Paths a revert or a removal could not put back, the view, or the
    /// tree the kernel cannot walk.
    pub unreverted: Vec<String>,
    /// Where the last scan's budget ran out.
    pub truncated: Vec<String>,
}

/// How a scan that could not run is taken (T08 §4.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanFailure {
    /// An apply's journal is pending (`recovery_pending`): wait for it.
    Wait,
    /// What the scan compares with or walks cannot be relied on: escalated
    /// (audited, `GET /v2/health` at most `degraded`), and P4 refuses
    /// `lisa` (`drift_unreverted`). The factory's system skills missing
    /// (`system_skills_missing`, T08-13 after #376: nothing is deleted),
    /// and, before a start of `lisa`, a tree P2 should have made
    /// (`lisa_tree_unsafe`).
    Escalate,
    /// Anything else (the store unreadable, an I/O error): P4 counts a
    /// failure (retried at the supervisor's backoff); a pass warns and the
    /// next one tries again.
    Retry,
}

/// [`ScanFailure`] for an error `code` of T08-13, before a start of `lisa`
/// (P4) or while serving. While serving, `lisa_tree_unsafe` only warns
/// (T08 §4.9): a home not prepared yet has no `skills/` or `plugins/`.
#[must_use]
pub fn scan_failure(code: &str, before_lisa: bool) -> ScanFailure {
    match code {
        "recovery_pending" => ScanFailure::Wait,
        "system_skills_missing" => ScanFailure::Escalate,
        "lisa_tree_unsafe" if before_lisa => ScanFailure::Escalate,
        _ => ScanFailure::Retry,
    }
}

/// What a periodic pass asks of the loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// The interval.
    Wait,
    /// A truncated scan made progress: scan again at once.
    Again,
    /// Skill text waits to be left alone: scan again after this.
    Coalesce(Duration),
}

/// One scan and what was done about it, before the skill text.
struct Round {
    generation: GenerationId,
    view: Option<ViewDamage>,
    view_repair: Option<Result<bool, String>>,
    reverts: Reverts,
    removed: Reverts,
    free: Vec<String>,
    truncated: Vec<String>,
    unnamed: Vec<String>,
    removable: BTreeSet<String>,
}

impl Round {
    fn failed(&self) -> Vec<String> {
        self.reverts
            .failed
            .iter()
            .chain(&self.removed.failed)
            .map(|(path, _)| path.clone())
            .collect()
    }

    fn progress(&self) -> bool {
        !self.reverts.reverted.is_empty() || !self.removed.reverted.is_empty()
    }

    fn operations(&self) -> Vec<WireOp> {
        self.reverts
            .reverted
            .iter()
            .filter_map(Reverted::operation)
            .collect()
    }
}

/// The scan and its immediate actions (blocking): the view repaired,
/// protected drift reverted, names that are not UTF-8 removed.
fn round(store: &GenerationStore, layout: &ApplyLayout) -> Result<Round, ApplyError> {
    let drift = apply::scan(store, layout)?;
    let view_repair = drift
        .view
        .as_ref()
        .map(|_| apply::repair_view(store, layout).map_err(|e| e.to_string()));
    let reverts = if drift.protected.is_empty() {
        Reverts::default()
    } else {
        apply::revert(store, layout, &drift.protected)?
    };
    let removed = if drift.unnamed_entries.is_empty() {
        Reverts::default()
    } else {
        apply::remove_unnamed(store, layout, &drift.unnamed_entries)?
    };
    let removable = drift.unnamed_entries.iter().map(shown).collect();
    Ok(Round {
        generation: drift.generation,
        view: drift.view,
        view_repair,
        reverts,
        removed,
        free: drift.free,
        truncated: drift.truncated,
        unnamed: drift.unnamed,
        removable,
    })
}

fn shown(entry: &UnnamedEntry) -> String {
    format!("{}/{}", entry.parent, String::from_utf8_lossy(&entry.name))
}

/// What was found on a reverted path, for the audit: never content.
fn found(found: &Found) -> Value {
    match found {
        Found::Absent => json!({"kind": "absent"}),
        Found::File {
            mode, size, links, ..
        } => json!({"kind": "file", "mode": format!("{mode:o}"), "size": size, "links": links}),
        Found::Link { target } => json!({"kind": "link", "target": target}),
        Found::Directory => json!({"kind": "directory"}),
        Found::Other => json!({"kind": "other"}),
    }
}

/// `drift.adopted` for an adoption (T08 §4.9), as step 8 and #336's
/// fallback record it.
#[must_use]
pub fn adopted_event(adopted: &Adopted, tainted: bool) -> AuditEvent {
    let generation = adopted.applied.generation;
    let mut event = AuditEvent::new(
        "drift.adopted",
        Principal::Kernel,
        format!("generation {generation} takes in LISA's skill text"),
    );
    event.generation = Some(generation);
    event.data = json!({
        "generation": generation,
        "previous": adopted.applied.previous,
        "paths": adopted.paths,
        "tainted": tainted,
    });
    event
}

/// A generation whose recorded verification failed, still in force:
/// current itself, or under drift adoptions made on top of it (by step 8 or
/// #336's fallback, which verify nothing and must not bury it either).
/// Whatever its source (#385 review): a change, a rollback, a factory
/// update, the first generation, or a drift generation a failed
/// verification was recorded for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailedInForce {
    pub current: GenerationId,
    /// The failed generation.
    pub failed: GenerationId,
    /// The generation it replaced: what a person's rollback goes back to;
    /// `None` for the first generation.
    pub to: Option<GenerationId>,
}

/// How many generations the walk of [`failed_in_force`] and
/// [`adoption_held`] reads at most: adoptions are at most one per scan.
/// A longer chain of drift generations is an error, never "nothing in
/// force" (ADR 0007, fail closed; #436 review): the hold reads an error as
/// a hold, and health as `generation: null`.
pub const DRIFT_WALK_LIMIT: usize = 4096;

/// The error for a chain of drift generations longer than
/// [`DRIFT_WALK_LIMIT`].
fn walk_too_long() -> String {
    format!(
        "more than {DRIFT_WALK_LIMIT} drift generations on top of each other: the generation in \
         force is not found"
    )
}

/// Where the walk from the current generation down through `Source::Drift`
/// parents stops: at a generation whose recorded verification failed,
/// whatever its source, or else at the generation in force (the first that
/// is not a drift adoption).
enum Stop {
    Failed(andromeda_harness::store::Meta),
    InForce(andromeda_harness::store::Meta),
}

/// The one walk [`failed_in_force`] and [`adoption_held`] take, with the
/// current generation; `None` without one.
///
/// # Errors
/// The store cannot be read, or the walk passes [`DRIFT_WALK_LIMIT`].
fn walk(store: &GenerationStore) -> Result<Option<(GenerationId, Stop)>, String> {
    let Some(current) = store.pointers().map_err(|e| e.to_string())?.current else {
        return Ok(None);
    };
    let mut generation = current;
    for _ in 0..DRIFT_WALK_LIMIT {
        let meta = store.meta(generation).map_err(|e| e.to_string())?;
        if meta.verify.as_ref().is_some_and(|v| !v.ok) {
            return Ok(Some((current, Stop::Failed(meta))));
        }
        match (&meta.source, meta.parent) {
            (Source::Drift {}, Some(parent)) => generation = parent,
            _ => return Ok(Some((current, Stop::InForce(meta)))),
        }
    }
    Err(walk_too_long())
}

/// [`FailedInForce`] in `store`, if any: from the current generation down
/// through `Source::Drift` parents to a generation whose recorded
/// verification failed, whatever its source.
///
/// # Errors
/// The store cannot be read, or the walk passes [`DRIFT_WALK_LIMIT`].
pub fn failed_in_force(store: &GenerationStore) -> Result<Option<FailedInForce>, String> {
    Ok(match walk(store)? {
        Some((current, Stop::Failed(meta))) => Some(FailedInForce {
            current,
            failed: meta.generation,
            to: meta.parent,
        }),
        _ => None,
    })
}

/// Why skill text may not be adopted over the current generation now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdoptionHeld {
    /// The reason's code: [`CURRENT_UNVERIFIED`] or [`VERIFY_PENDING`].
    pub code: &'static str,
    /// The generation that holds it: the failed one, or the one waiting
    /// for its verification.
    pub generation: GenerationId,
}

/// A hold on adopting skill text as the drift handling last decided it
/// ([`DriftGuard::adoption_hold`], `GET /v2/health`'s
/// `drift.adoption_held`, release item 37).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdoptionHold {
    /// [`adoption_held`]'s code: [`VERIFY_PENDING`] or
    /// [`CURRENT_UNVERIFIED`].
    pub code: &'static str,
    /// When the hold with this code began (another code is another hold,
    /// as its `drift.reverted{held: "adoption"}` record is another).
    pub since: DateTime<Utc>,
}

/// May drift be adopted over the current generation? The one place that
/// says (#372 review): not while a generation whose verification failed is
/// in force, whatever its source ([`failed_in_force`], [`CURRENT_UNVERIFIED`]):
/// an adoption would bury it (health would stop showing it, and no later
/// start rolls back a drift generation), and a failed generation in force
/// is for a person to roll back or fix (T04 §4.6: no automatic rollback
/// while the kernel serves). Nor while the generation in force has yet to
/// be verified at the start (`needs_start_verify`, [`VERIFY_PENDING`],
/// release item 17): P4 (step 13) runs before the start's verification
/// (after steps 13 and 14), which checks the current generation only, so an
/// adoption on top of an image's factory update (or a recovered change)
/// would leave it never verified. The hold ends once that verification
/// records a result. `None`: it may.
///
/// # Errors
/// The store cannot be read, or the generation in force is not found
/// within [`DRIFT_WALK_LIMIT`]: either holds the adoption (`may_adopt`).
pub fn adoption_held(store: &GenerationStore) -> Result<Option<AdoptionHeld>, String> {
    Ok(match walk(store)? {
        None => None,
        Some((_, Stop::Failed(meta))) => Some(AdoptionHeld {
            code: CURRENT_UNVERIFIED,
            generation: meta.generation,
        }),
        Some((_, Stop::InForce(meta))) => meta.needs_start_verify().then_some(AdoptionHeld {
            code: VERIFY_PENDING,
            generation: meta.generation,
        }),
    })
}

/// The owners and groups of the LISA domain: the kernel's account, and
/// the groups `andromeda-init` gave `kernel/` and `LISA_HOME` (as step 8's
/// apply layout takes them).
fn owners(paths: &Paths) -> Result<Owners, String> {
    use std::os::unix::fs::MetadataExt as _;
    let gid = |p: &Path| {
        std::fs::metadata(p)
            .map(|m| m.gid())
            .map_err(|e| format!("{}: {e}", p.display()))
    };
    Ok(Owners {
        kernel_uid: rustix::process::geteuid().as_raw(),
        kernel_gid: gid(&paths.kernel_dir())?,
        harness_gid: gid(&paths.lisa_home())?,
    })
}

/// The kernel's drift handling: P2–P4 and the periodic scan.
pub struct DriftGuard {
    paths: Paths,
    /// P3's hook profile and timing (`andromeda_lisa::P3Inputs`).
    inputs: Result<P3Inputs, String>,
    audit: AuditLog,
    /// The generation the kernel names, set after an adoption made here
    /// (#372 review blocker 2).
    context: Arc<BootContext>,
    proposals: Arc<dyn DriftProposals>,
    coalesce: Duration,
    p4_rounds: usize,
    /// When the last scan completed (`GET /v2/health`'s `checked_at`).
    checked_at: StdMutex<Option<DateTime<Utc>>>,
    /// The proposals on their way, and the paths of each, for shutdown.
    proposing: StdMutex<tokio::task::JoinSet<()>>,
    pending: Arc<StdMutex<BTreeMap<u64, Vec<String>>>>,
    next_proposal: AtomicU64,
    /// One pass at a time.
    turn: tokio::sync::Mutex<()>,
    escalation: StdMutex<Option<Escalation>>,
    /// When skill text was first seen since the last scan without any.
    first_free: StdMutex<Option<tokio::time::Instant>>,
    /// Names that are not UTF-8 outside `skills/` already audited.
    unnamed_seen: StdMutex<BTreeSet<String>>,
    /// The hold on skill text now, once recorded: its reason and when it
    /// began (`GET /v2/health`).
    held: StdMutex<Option<AdoptionHold>>,
}

impl std::fmt::Debug for DriftGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriftGuard")
            .field("lisa_home", &self.paths.lisa_home())
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why a blocking task did not finish.
fn joined<T>(r: Result<T, tokio::task::JoinError>) -> Result<T, String> {
    r.map_err(|e| format!("the drift task did not finish: {e}"))
}

impl DriftGuard {
    /// `call_ttl_seconds` is `[approvals]`'s: P3's inputs, the hook timings
    /// (T11 §4.4.2) and the hook profile (T11's default, `minimal`, until
    /// the deployment configuration has `[lisa] hook_profile`, T11 §12
    /// item 8), come from it through `andromeda_lisa::P3Inputs`, the one
    /// place `andromeda state import`'s target check takes them from too
    /// (`p3_files`, #424 review): the two never render differently. What
    /// was reverted is proposed through `proposals`.
    #[must_use]
    pub fn new(
        paths: Paths,
        audit: AuditLog,
        context: Arc<BootContext>,
        call_ttl_seconds: u64,
        proposals: Arc<dyn DriftProposals>,
    ) -> Self {
        Self {
            paths,
            inputs: P3Inputs::from_deployment(call_ttl_seconds).map_err(|e| e.to_string()),
            audit,
            context,
            proposals,
            coalesce: COALESCE,
            p4_rounds: P4_ROUNDS,
            checked_at: StdMutex::new(None),
            proposing: StdMutex::new(tokio::task::JoinSet::new()),
            pending: Arc::new(StdMutex::new(BTreeMap::new())),
            next_proposal: AtomicU64::new(0),
            turn: tokio::sync::Mutex::new(()),
            escalation: StdMutex::new(None),
            first_free: StdMutex::new(None),
            unnamed_seen: StdMutex::new(BTreeSet::new()),
            held: StdMutex::new(None),
        }
    }

    /// How long skill text must be left alone before it is adopted
    /// (tests shorten [`COALESCE`]).
    #[must_use]
    pub fn with_coalesce(mut self, coalesce: Duration) -> Self {
        self.coalesce = coalesce;
        self
    }

    /// P4's rounds while a scan stays truncated (tests lower
    /// [`P4_ROUNDS`]).
    #[must_use]
    pub fn with_p4_rounds(mut self, rounds: usize) -> Self {
        self.p4_rounds = rounds.max(1);
        self
    }

    /// The escalation in force, if any.
    #[must_use]
    pub fn escalation(&self) -> Option<Escalation> {
        lock(&self.escalation).clone()
    }

    /// When the last scan completed, clean or not; `None` before the
    /// first (F06 §3.2's `checked_at`). A scan an error cut short does not
    /// count.
    #[must_use]
    pub fn checked_at(&self) -> Option<DateTime<Utc>> {
        *lock(&self.checked_at)
    }

    fn checked(&self) {
        *lock(&self.checked_at) = Some(Utc::now());
    }

    /// The hold on adopting skill text as the drift handling last decided
    /// it, for `GET /v2/health` (release item 37), not a new walk of the
    /// store. Set when a pass or P4 holds skill text back
    /// ([`adoption_held`], [`DriftGuard::hold`]); cleared by a pass or P4
    /// that finds adoption allowed. A pass with no skill text to adopt
    /// changes nothing, nor does one that cannot read the store (that holds
    /// too, and shows as health's `generation: null`). In memory only:
    /// `None` after a restart until a pass or P4 holds skill text again,
    /// which audits the hold again and starts a new `since`.
    #[must_use]
    pub fn adoption_hold(&self) -> Option<AdoptionHold> {
        *lock(&self.held)
    }

    fn escalate(&self, unreverted: Vec<String>, truncated: Vec<String>) {
        let mut escalation = lock(&self.escalation);
        let since = escalation.as_ref().map_or_else(Utc::now, |e| e.since);
        tracing::error!(
            ?unreverted,
            ?truncated,
            "drift the kernel could not put back or did not look at: escalated (T08 §4.9)"
        );
        *escalation = Some(Escalation {
            since,
            unreverted,
            truncated,
        });
    }

    fn clear(&self) {
        if lock(&self.escalation).take().is_some() {
            tracing::info!("the drift escalation is over: a scan looked at everything");
        }
    }

    fn layout(&self) -> Result<(ApplyLayout, Owners), String> {
        let owners = owners(&self.paths)?;
        let layout = ApplyLayout::of(
            &self.paths,
            Groups {
                kernel: owners.kernel_gid,
                harness: owners.harness_gid,
            },
        );
        Ok((layout, owners))
    }

    async fn record(&self, mut event: AuditEvent, generation: Option<GenerationId>) {
        event.generation = generation;
        if let Err(error) = self.audit.append(event, Durability::Sync, Utc::now()).await {
            tracing::error!(%error, "a drift record could not be audited");
        }
    }

    async fn reverted(&self, check: &str, generation: Option<GenerationId>, data: Value) {
        let path = data
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("the view")
            .to_owned();
        let mut event = AuditEvent::new(
            "drift.reverted",
            Principal::Kernel,
            format!("{check}: {path} put back"),
        );
        let mut data = data;
        data["check"] = json!(check);
        event.data = data;
        self.record(event, generation).await;
    }

    /// The audit of one round: one `drift.reverted` for each path put back,
    /// removed or failed, and for a view repaired; names that are not
    /// UTF-8 and cannot be removed once each.
    async fn record_round(&self, check: &str, r: &Round) {
        let g = Some(r.generation);
        if let (Some(view), Some(repair)) = (&r.view, &r.view_repair) {
            let data = match repair {
                Ok(_) => json!({"view": view.paths, "link": view.link}),
                Err(e) => json!({"view": view.paths, "link": view.link, "failed": e}),
            };
            self.reverted(check, g, data).await;
        }
        for one in &r.reverts.reverted {
            let data = json!({
                "path": one.path, "found": found(&one.found), "restored": one.restored,
                "metadata_only": one.metadata_only, "reason": one.reason,
            });
            self.reverted(check, g, data).await;
        }
        for one in &r.removed.reverted {
            self.reverted(
                check,
                g,
                json!({"path": one.path, "unnamed": true, "restored": false}),
            )
            .await;
        }
        for (path, error) in r.reverts.failed.iter().chain(&r.removed.failed) {
            let data = json!({"path": path, "failed": error.to_string(), "code": error.code()});
            self.reverted(check, g, data).await;
        }
        let new: Vec<String> = {
            let mut seen = lock(&self.unnamed_seen);
            r.unnamed
                .iter()
                .filter(|p| !r.removable.contains(*p) && seen.insert((*p).clone()))
                .cloned()
                .collect()
        };
        for path in new {
            self.reverted(
                check,
                g,
                json!({"path": path, "unnamed": true, "removable": false}),
            )
            .await;
        }
    }

    /// A scan that could not run and must not be passed over
    /// ([`ScanFailure::Escalate`]): escalated, and audited
    /// `drift.reverted{failed, code}` when the escalation starts or its
    /// reason changes (not again at every interval while it lasts).
    async fn scan_failed(&self, check: &str, e: &ApplyError) {
        self.escalate_audited(check, e.code(), &e.to_string(), vec![])
            .await;
    }

    /// Escalated under `code`, and audited `drift.reverted{failed, code}`
    /// when the escalation starts or its reason changes (not again at
    /// every interval while it lasts).
    async fn escalate_audited(&self, check: &str, code: &str, why: &str, truncated: Vec<String>) {
        let reason = vec![code.to_owned()];
        let new = lock(&self.escalation)
            .as_ref()
            .is_none_or(|x| x.unreverted != reason);
        self.escalate(reason, truncated);
        if new {
            let mut event = AuditEvent::new(
                "drift.reverted",
                Principal::Kernel,
                format!("{check}: {why}"),
            );
            event.data = json!({"check": check, "failed": why, "code": code});
            self.record(event, None).await;
        }
    }

    /// What a revert found, proposed for a person (T08 §4.9), based on
    /// `base` (the generation in force once the round's adoption is
    /// made), at most [`MAX_OPERATIONS`] operations a change,
    /// each on a task of its own: the scan never waits for the staging
    /// lock or the queue.
    fn propose(&self, r: &Round, base: GenerationId) {
        let operations = r.operations();
        for chunk in operations.chunks(MAX_OPERATIONS) {
            let id = self.next_proposal.fetch_add(1, Ordering::Relaxed);
            let paths: Vec<String> = chunk.iter().map(|op| op.path().to_owned()).collect();
            lock(&self.pending).insert(id, paths);
            let (proposals, pending, chunk) = (
                Arc::clone(&self.proposals),
                Arc::clone(&self.pending),
                chunk.to_vec(),
            );
            lock(&self.proposing).spawn(async move {
                if let Err(error) = proposals.propose(base, chunk).await {
                    tracing::warn!(%error, "what a drift revert found is not proposed");
                }
                lock(&pending).remove(&id);
            });
        }
    }

    /// At shutdown: the proposals on their way are waited for until
    /// `deadline`; any still on its way then is cut short and audited
    /// (`drift.reverted{proposed: false, code: "shutdown"}`), never lost
    /// without a word.
    pub async fn finish(&self, deadline: tokio::time::Instant) {
        let mut proposing = std::mem::take(&mut *lock(&self.proposing));
        let all = async { while proposing.join_next().await.is_some() {} };
        if tokio::time::timeout_at(deadline, all).await.is_ok() {
            return;
        }
        proposing.abort_all();
        while proposing.join_next().await.is_some() {}
        let left = std::mem::take(&mut *lock(&self.pending));
        for paths in left.into_values() {
            tracing::warn!(
                ?paths,
                "the shutdown cut short the proposal of what a drift revert found"
            );
            let mut event = AuditEvent::new(
                "drift.reverted",
                Principal::Kernel,
                "what the drift scan put back may not be proposed: the shutdown cut it short",
            );
            event.data = json!({"paths": paths, "proposed": false, "code": "shutdown"});
            self.record(event, None).await;
        }
    }

    /// Whether skill text may be adopted now ([`adoption_held`]), read on a
    /// blocking thread.
    async fn adoption(&self) -> Result<Option<AdoptionHeld>, String> {
        let dir = self.paths.generations_dir();
        joined(
            tokio::task::spawn_blocking(move || {
                let store = GenerationStore::open(&dir).map_err(|e| e.to_string())?;
                adoption_held(&store)
            })
            .await,
        )?
    }

    /// Skill text not adopted for `held`: audited (`drift.reverted{held:
    /// "adoption", code, generation, paths}`) when the hold starts or its
    /// reason changes, not at every scan that finds the same text (#372
    /// review). Nothing is escalated: the generation in force is for a
    /// person.
    async fn hold(&self, check: &str, held: AdoptionHeld, free: &[String]) {
        {
            let mut current = lock(&self.held);
            if current.is_some_and(|hold| hold.code == held.code) {
                return;
            }
            *current = Some(AdoptionHold {
                code: held.code,
                since: Utc::now(),
            });
        }
        let why = match held.code {
            VERIFY_PENDING => format!(
                "generation {} is not verified yet (the start verifies it)",
                held.generation
            ),
            _ => format!("generation {} failed its verification", held.generation),
        };
        tracing::warn!(code = held.code, generation = %held.generation, %why, "LISA's skill text is not adopted");
        let mut event = AuditEvent::new(
            "drift.reverted",
            Principal::Kernel,
            format!("{check}: LISA's skill text is held back: {why}"),
        );
        event.data = json!({
            "check": check, "held": "adoption", "code": held.code,
            "generation": held.generation, "paths": free,
        });
        self.record(event, Some(held.generation)).await;
    }

    /// May the round's skill text be adopted? `false` in a round where a
    /// revert failed (not called then), while [`adoption_held`] holds it
    /// (recorded once per reason, [`DriftGuard::hold`]), or when it cannot
    /// say (the store unreadable, the walk past [`DRIFT_WALK_LIMIT`]): fail
    /// closed.
    async fn may_adopt(&self, check: &str, r: &Round) -> bool {
        match self.adoption().await {
            Ok(None) => {
                *lock(&self.held) = None;
                true
            }
            Ok(Some(held)) => {
                if !r.free.is_empty() {
                    self.hold(check, held, &r.free).await;
                }
                false
            }
            Err(error) => {
                tracing::warn!(%error, "the drift scan could not read the store: nothing is adopted");
                false
            }
        }
    }

    /// Take in `free` (skill text) as tainted: `drift.adopted`, recorded
    /// before the adoption's journal is acknowledged (a crash in between is
    /// caught up by step 8). The generation made, if any.
    async fn adopt(&self, free: Vec<String>) -> Result<Option<GenerationId>, String> {
        let (layout, _) = self.layout()?;
        let store_dir = self.paths.generations_dir();
        let (adopted, layout) = joined(
            tokio::task::spawn_blocking(move || {
                let store = GenerationStore::open(&store_dir).map_err(|e| e.to_string())?;
                apply::adopt(&store, &layout, &free, ADOPTED_TAINTED, Utc::now())
                    .map(|a| (a, layout))
                    .map_err(|e| e.to_string())
            })
            .await,
        )??;
        let Some(adopted) = adopted else {
            return Ok(None);
        };
        self.audit
            .append(
                adopted_event(&adopted, ADOPTED_TAINTED),
                Durability::Sync,
                Utc::now(),
            )
            .await
            .map_err(|e| format!("drift.adopted could not be audited (the journal stays): {e}"))?;
        let change = adopted.applied.change;
        joined(
            tokio::task::spawn_blocking(move || {
                apply::acknowledge(&layout, &change).map_err(|e| e.to_string())
            })
            .await,
        )??;
        // The kernel names the generation in force (#372 review blocker 2):
        // T08-5 bases a change on the store's current generation and the
        // judge on the kernel's. Only skill text changed: the rules stay.
        self.context
            .set_generation(adopted.applied.generation, None);
        let (proposals, made) = (Arc::clone(&self.proposals), adopted.applied.generation);
        lock(&self.proposing).spawn(async move { proposals.adopted(made).await });
        Ok(Some(made))
    }

    async fn scan_round(&self) -> Result<Round, ApplyError> {
        let (layout, _) = self.layout().map_err(|e| ApplyError::Io {
            path: self.paths.lisa_home(),
            source: std::io::Error::other(e),
        })?;
        let store_dir = self.paths.generations_dir();
        tokio::task::spawn_blocking(move || {
            let store = GenerationStore::open(&store_dir)?;
            round(&store, &layout)
        })
        .await
        .map_err(|e| ApplyError::Io {
            path: PathBuf::from("drift"),
            source: std::io::Error::other(e.to_string()),
        })?
    }

    /// T11 §4.2.4's P2–P4, before a start of `lisa` or a scheduled run.
    ///
    /// # Errors
    /// Which check refused, and how (T11 §4.2.4): a wait, a counted
    /// failure, or fatal; the detail names the check.
    pub async fn before_lisa(&self) -> Result<(), RequestError> {
        let _turn = self.turn.lock().await;
        let owners = self.prepare().await?;
        self.materialize(owners).await?;
        self.p4().await
    }

    /// P2, and the fixed part of P3 (`.home/`, `config.env`, the kept
    /// root files): `prepare_lisa_home`.
    async fn prepare(&self) -> Result<Owners, RequestError> {
        let (_, owners) = self
            .layout()
            .map_err(|e| RequestError::Fatal(format!("preflight P2: cannot read {e}")))?;
        let home = self.paths.lisa_home();
        let report = joined(
            tokio::task::spawn_blocking(move || andromeda_lisa::prepare_lisa_home(&home, &owners))
                .await,
        )
        .map_err(|e| RequestError::Refused(format!("preflight P2: {e}")))?
        .map_err(|e| RequestError::Fatal(format!("preflight P2: {e}")))?;
        if !report.repaired.is_empty() || !report.created.is_empty() {
            tracing::info!(created = ?report.created, repaired = ?report.repaired, "preflight P2");
        }
        self.record_ring0(&report.reverted).await;
        Ok(owners)
    }

    /// P3: the plugin (rendered from the installed templates) and the
    /// system skills.
    async fn materialize(&self, owners: Owners) -> Result<(), RequestError> {
        let p3 = |e: String| RequestError::Fatal(format!("preflight P3: {e}"));
        let inputs = self.inputs.clone().map_err(p3)?;
        let paths = self.paths.clone();
        let reverted = joined(
            // `andromeda_lisa::p3`: what `andromeda state import` renders
            // a target's lisa/ against (`p3_files`, #424).
            tokio::task::spawn_blocking(move || {
                andromeda_lisa::p3(
                    &paths.lisa_home(),
                    &paths,
                    inputs.profile,
                    inputs.timing,
                    env!("CARGO_PKG_VERSION"),
                    &owners,
                )
                .map_err(|e| e.to_string())
            })
            .await,
        )
        .and_then(|r| r)
        .map_err(p3)?;
        self.record_ring0(&reverted).await;
        Ok(())
    }

    /// `drift.reverted` for each Ring 0 entry P2 or P3 put back.
    async fn record_ring0(&self, reverted: &[PathBuf]) {
        let home = self.paths.lisa_home();
        for path in reverted {
            let shown = path
                .strip_prefix(&home)
                .unwrap_or(path)
                .display()
                .to_string();
            self.reverted(
                "P3",
                None,
                json!({"path": shown, "ring0": true, "restored": true}),
            )
            .await;
        }
    }

    /// P4 (T08 §4.9): rounds while the scan is truncated and each made
    /// progress, at most [`P4_ROUNDS`]; running out of them escalates
    /// (`scan_not_converging`). Skill text is adopted only when no revert
    /// failed and [`adoption_held`] does not hold it; a failed change in
    /// force stays current, for a person.
    async fn p4(&self) -> Result<(), RequestError> {
        let unreverted = |what: String| {
            RequestError::Fatal(format!(
                "preflight P4 ({DRIFT_UNREVERTED}): {what}; fix it with `andromeda rescue fix-perms`"
            ))
        };
        let mut truncated = Vec::new();
        for _ in 0..self.p4_rounds {
            let r = match self.scan_round().await {
                Ok(r) => r,
                Err(e) => {
                    return Err(match scan_failure(e.code(), true) {
                        ScanFailure::Wait => {
                            RequestError::Unavailable(format!("preflight P4: {e}; waiting for it"))
                        }
                        ScanFailure::Escalate => {
                            self.scan_failed("P4", &e).await;
                            unreverted(e.to_string())
                        }
                        ScanFailure::Retry => RequestError::Refused(format!(
                            "preflight P4: the drift check failed: {e}"
                        )),
                    });
                }
            };
            self.checked();
            self.record_round("P4", &r).await;
            let failed = r.failed();
            if !failed.is_empty() {
                self.propose(&r, r.generation);
                self.escalate(failed.clone(), r.truncated.clone());
                return Err(unreverted(format!(
                    "could not put back {}",
                    failed.join(", ")
                )));
            }
            let mut base = r.generation;
            // Never adopted over a generation that may not take it.
            if !r.free.is_empty() && self.may_adopt("P4", &r).await {
                match self.adopt(r.free.clone()).await {
                    Ok(Some(made)) => base = made,
                    Ok(None) => {}
                    Err(error) => {
                        tracing::warn!(%error, "LISA's skill text was not adopted before its start");
                    }
                }
            }
            self.propose(&r, base);
            if r.truncated.is_empty() {
                self.view_escalation(&r);
                return Ok(());
            }
            if !r.progress() {
                self.escalate(vec![], r.truncated.clone());
                return Err(unreverted(format!(
                    "the scan stops short of {} and puts nothing back",
                    r.truncated.join(", ")
                )));
            }
            truncated = r.truncated;
        }
        let why = format!(
            "the scan is still truncated after {} rounds, each putting something back",
            self.p4_rounds
        );
        self.escalate_audited("P4", SCAN_NOT_CONVERGING, &why, truncated)
            .await;
        Err(unreverted(why))
    }

    /// A clean scan ends the escalation, unless the view could not be
    /// repaired.
    fn view_escalation(&self, r: &Round) {
        match &r.view_repair {
            Some(Err(e)) => self.escalate(vec![format!("the view: {e}")], vec![]),
            _ => self.clear(),
        }
    }

    /// One periodic pass (T08 §4.9's timer). Skill text is adopted only in
    /// a round where no revert failed and [`adoption_held`] does not hold
    /// it (#372 review blocker 1).
    pub async fn pass(&self) -> Next {
        let _turn = self.turn.lock().await;
        let r = match self.scan_round().await {
            Ok(r) => r,
            Err(e) => {
                match scan_failure(e.code(), false) {
                    ScanFailure::Wait => {
                        tracing::warn!(error = %e, "an apply's journal is pending: the drift scan waits");
                    }
                    ScanFailure::Escalate => self.scan_failed("scan", &e).await,
                    ScanFailure::Retry => {
                        tracing::warn!(error = %e, "the drift scan failed; the next one tries again");
                    }
                }
                return Next::Wait;
            }
        };
        self.checked();
        self.record_round("scan", &r).await;
        let failed = r.failed();
        let mut base = r.generation;
        let mut next = Next::Wait;
        // No adoption in a round where a revert failed, nor over a
        // generation that may not take it (#372 review blocker 1).
        if failed.is_empty() && self.may_adopt("scan", &r).await {
            let (after, adopted) = self.coalesced(&r).await;
            next = after;
            if let Some(made) = adopted {
                base = made;
            }
        }
        self.propose(&r, base);
        if !failed.is_empty() || !r.truncated.is_empty() {
            self.escalate(failed, r.truncated.clone());
            if !r.truncated.is_empty() && r.progress() {
                return Next::Again;
            }
            return next;
        }
        self.view_escalation(&r);
        next
    }

    /// Skill text: adopted once it has been left alone [`COALESCE`]; until
    /// then the next scan comes when that is up. The generation adopted,
    /// if any.
    async fn coalesced(&self, r: &Round) -> (Next, Option<GenerationId>) {
        if r.free.is_empty() {
            *lock(&self.first_free) = None;
            return (Next::Wait, None);
        }
        let now = tokio::time::Instant::now();
        let first = *lock(&self.first_free).get_or_insert(now);
        let waited = now.duration_since(first);
        if waited < self.coalesce {
            return (Next::Coalesce(self.coalesce.saturating_sub(waited)), None);
        }
        *lock(&self.first_free) = None;
        match self.adopt(r.free.clone()).await {
            Ok(adopted) => (Next::Wait, adopted),
            Err(error) => {
                tracing::warn!(%error, "LISA's skill text was not adopted");
                (Next::Wait, None)
            }
        }
    }

    /// Scan every `interval` until `shutdown` turns true, the first at once.
    #[must_use = "the scan runs until the shutdown; abort it to stop it sooner"]
    pub fn watch(
        self: Arc<Self>,
        interval: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut wait = Duration::ZERO;
            loop {
                if *shutdown.borrow() {
                    return;
                }
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    _ = shutdown.changed() => continue,
                }
                wait = match self.pass().await {
                    Next::Wait => interval,
                    Next::Again => Duration::ZERO,
                    Next::Coalesce(left) => left.min(interval),
                };
            }
        })
    }
}

/// The preflight `andromedad` runs before each start of `lisa` and each
/// scheduled run: P1 (`installed`, `start::InstalledLisa` in production),
/// then P2–P4 ([`DriftGuard::before_lisa`]).
pub struct KernelPreflight {
    pub installed: Arc<dyn crate::start::LisaPreflight>,
    pub home: Arc<DriftGuard>,
}

impl crate::start::LisaPreflight for KernelPreflight {
    /// P1–P4 as one reason (what a scheduled run is skipped with).
    fn check(&self, paths: &Paths) -> BoxFut<'_, Result<(), String>> {
        let paths = paths.clone();
        Box::pin(async move {
            self.before_start(&paths)
                .await
                .map_err(|e| crate::start::reason(&e).to_owned())
        })
    }

    fn before_start(&self, paths: &Paths) -> BoxFut<'_, Result<(), RequestError>> {
        let paths = paths.clone();
        Box::pin(async move {
            self.installed
                .check(&paths)
                .await
                .map_err(RequestError::Fatal)?;
            self.home.before_lisa().await
        })
    }
}
