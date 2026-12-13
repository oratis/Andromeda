//! The production [`Applier`] (T08-7 part 2; Track B, coordinator
//! 2026-12-12): what `POST /v2/changes/{id}/apply` runs once the change
//! service has checked the approval and the digest.
//!
//! In order, for one [`ApprovedChange`]:
//! 1. T08-8's [`apply::apply`] in `spawn_blocking`, under the store lock it
//!    takes itself: the new generation, the switch, the journal kept;
//! 2. `generation.activated`, with the approval it used, synchronously in
//!    the audit log, before anything acknowledges the journal (T08 §4.8
//!    step 7);
//! 3. [`activation::settle`] (T04-11): reload, verify, record the result in
//!    `meta.json`, acknowledge; on a failed verification, roll back with
//!    proposer `system`, audited `generation.rolled_back`.
//!
//! Its answers, as the change service maps them (`changes.rs`):
//! - verified: `Ok`, the change `applied`;
//! - rolled back: [`VERIFICATION_FAILED`], `rolled_back`;
//! - not verified and not rolled back, or switched but its record refused:
//!   [`VERIFICATION_UNRECOVERED`] with the generation, `applied` unverified
//!   (a refused record leaves the journal: the next start records it, #345);
//! - superseded by another activation: `generation_conflict`;
//! - T08-8 refused (`drift_pending`, `generation_conflict`, …): its code,
//!   nothing switched;
//! - before steps 13 and 14 have parts to reload ([`PartsCell`] empty):
//!   [`COMPONENTS_NOT_READY`], the change still `approved`.
//!
//! **Packages:** T08-10's package step runs through the executor
//! (`crate::packages::ExecPackages`). Only without an executor service is a
//! change that touches `packages.toml` refused before it moves
//! ([`Applier::unwired_part`]: 503 `apply_unavailable`,
//! `details.part: "packages"`), staying `approved`, untouched; the check in
//! `run` is a second line: without the step the change could not run, and a
//! rollback could not undo what a package step installed.

use std::os::unix::fs::MetadataExt as _;
use std::sync::{Arc, PoisonError, RwLock};

use andromeda_core::{Paths, Principal};
use andromeda_harness::apply::{self, Applied, ApplyLayout, Groups, NoPackages, PackageStep};
use andromeda_harness::change::Proposal;
use andromeda_harness::store::{Domain, GenerationStore};
use andromeda_runtime::sessions::PortFuture;
use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use chrono::{DateTime, Utc};
use serde_json::json;

use crate::activation::{self, Parts, Settle, Settled};
use crate::changes::{
    APPLY_NOT_WIRED, Activated, Applier, ApplyFailure, ApprovedChange, COMPONENTS_NOT_READY,
    VERIFICATION_FAILED, VERIFICATION_UNRECOVERED,
};

/// The parts an activation reloads, once `serve` has them (steps 13 and
/// 14; `Booted::set_parts`). Shared between the kernel and its applier.
#[derive(Clone, Default)]
pub struct PartsCell(Arc<RwLock<Option<Arc<dyn Parts>>>>);

impl std::fmt::Debug for PartsCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartsCell")
            .field("ready", &self.get().is_some())
            .finish()
    }
}

impl PartsCell {
    /// From now on, applies reload and verify through `parts`.
    pub fn set(&self, parts: Arc<dyn Parts>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Some(parts);
    }

    fn get(&self) -> Option<Arc<dyn Parts>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The kernel's applier (see the module).
pub struct KernelApplier {
    paths: Paths,
    audit: AuditLog,
    parts: PartsCell,
    /// T08-10's package step over the executor; `None` without an executor
    /// service, when a change to `packages.toml` is refused before it moves.
    packages: Option<Arc<crate::packages::ExecPackages>>,
}

impl KernelApplier {
    #[must_use]
    pub const fn new(
        paths: Paths,
        audit: AuditLog,
        parts: PartsCell,
        packages: Option<Arc<crate::packages::ExecPackages>>,
    ) -> Self {
        Self {
            paths,
            audit,
            parts,
            packages,
        }
    }

    async fn run(
        &self,
        change: &ApprovedChange,
        now: DateTime<Utc>,
    ) -> Result<Activated, ApplyFailure> {
        let Some(parts) = self.parts.get() else {
            return Err(failure(
                COMPONENTS_NOT_READY,
                "the kernel's parts an activation reloads are not up yet (startup steps 13 \
                 and 14): apply it again once the kernel serves",
            ));
        };
        if self.packages.is_none() && touches_packages(change.proposal()) {
            return Err(failure(
                APPLY_NOT_WIRED,
                "a change to packages.toml cannot be applied yet: the package step in \
                 andromedad is not wired (T08-10)",
            ));
        }
        let store = GenerationStore::open(&self.paths.generations_dir())
            .map_err(|e| failure("internal", format!("the generation store: {e}")))?;
        let layout = layout(&self.paths)?;
        let packages: Arc<dyn PackageStep + Send + Sync> = match &self.packages {
            Some(step) => Arc::clone(step) as Arc<dyn PackageStep + Send + Sync>,
            None => Arc::new(NoPackages),
        };
        let applied = {
            let (store, layout, packages) = (store.clone(), layout.clone(), Arc::clone(&packages));
            let (id, proposal, digest, tainted) = (
                change.change(),
                change.proposal().clone(),
                change.digest().clone(),
                change.tainted(),
            );
            tokio::task::spawn_blocking(move || {
                apply::apply(
                    &store,
                    &layout,
                    &apply::Request {
                        change: &id,
                        proposal: &proposal,
                        expected_digest: &digest,
                        tainted,
                        now,
                    },
                    &*packages,
                )
            })
            .await
            .map_err(|e| failure("internal", format!("the apply did not finish: {e}")))?
            .map_err(|e| failure(e.code(), e.to_string()))?
        };
        let activated = Activated {
            generation: applied.generation,
            previous: applied.previous,
        };
        // Recorded before anything acknowledges the journal: refused, the
        // journal stays and the next start records the activation (#345).
        if let Err(e) = record_activated(&self.audit, change, &applied, now).await {
            return Err(ApplyFailure {
                code: VERIFICATION_UNRECOVERED.into(),
                message: format!(
                    "generation {} is current but its activation could not be audited ({e}): \
                     the next start records it",
                    applied.generation
                ),
                activated: Some(activated),
            });
        }
        let settle = Settle {
            store,
            layout,
            // A rollback runs the package step backwards.
            packages,
            audit: Arc::new(self.audit.clone()),
            // apt waits for the next start while the channel is closed.
            apt_deferred: self.packages.as_ref().is_some_and(|p| {
                p.channel() == andromeda_harness::package_apply::AptChannel::Closed
            }),
        };
        match activation::settle(&settle, &*parts, &applied, now).await {
            Settled::Verified(_) => Ok(activated),
            Settled::RolledBack { failed, .. } => Err(failure(
                VERIFICATION_FAILED,
                format!("rolled back: {}", failures(&failed)),
            )),
            Settled::Unrecovered { failed, why } => Err(ApplyFailure {
                code: VERIFICATION_UNRECOVERED.into(),
                message: format!("{why}: {}", failures(&failed)),
                activated: Some(activated),
            }),
            Settled::Superseded { failed, current } => Err(failure(
                "generation_conflict",
                format!(
                    "generation {current} became current meanwhile, so nothing was rolled back: {}",
                    failures(&failed)
                ),
            )),
        }
    }
}

impl Applier for KernelApplier {
    /// A change to `packages.toml` is refused before it moves (see the
    /// module): it stays `approved`, no journal, no generation, its
    /// approval unused.
    fn unwired_part(&self, proposal: &Proposal) -> Option<&'static str> {
        (self.packages.is_none() && touches_packages(proposal)).then_some("packages")
    }

    fn apply<'a>(
        &'a self,
        change: &'a ApprovedChange,
        now: DateTime<Utc>,
    ) -> PortFuture<'a, Result<Activated, ApplyFailure>> {
        Box::pin(self.run(change, now))
    }
}

fn failure(code: &str, message: impl Into<String>) -> ApplyFailure {
    ApplyFailure {
        code: code.into(),
        message: message.into(),
        activated: None,
    }
}

/// Each failed check and why, as the change's record shows them.
fn failures(v: &crate::reload::Verification) -> String {
    if v.failures.is_empty() {
        return "verification failed".into();
    }
    v.failures
        .iter()
        .map(|(name, why)| format!("{name}: {why}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Whether the change puts or deletes `packages.toml`: T08-8 then runs the
/// package step whenever the file's content changes.
fn touches_packages(proposal: &Proposal) -> bool {
    proposal
        .operations
        .iter()
        .any(|op| op.domain() == Domain::Andromeda && op_path(op) == "packages.toml")
}

fn op_path(op: &andromeda_harness::change::Operation) -> &str {
    match op {
        andromeda_harness::change::Operation::Put { path, .. }
        | andromeda_harness::change::Operation::Delete { path, .. } => path,
    }
}

/// T08-8's layout, with the groups `andromeda-init` gave the volume.
fn layout(paths: &Paths) -> Result<ApplyLayout, ApplyFailure> {
    let gid = |p: &std::path::Path| {
        std::fs::metadata(p)
            .map(|m| m.gid())
            .map_err(|e| failure("internal", format!("{}: {e}", p.display())))
    };
    Ok(ApplyLayout::of(
        paths,
        Groups {
            kernel: gid(&paths.kernel_dir())?,
            harness: gid(&paths.lisa_home())?,
        },
    ))
}

/// `generation.activated` for an applied change, with the approval it used
/// (T08 §4.7 part 1: written before `acknowledge`).
async fn record_activated(
    audit: &AuditLog,
    change: &ApprovedChange,
    applied: &Applied,
    now: DateTime<Utc>,
) -> Result<u64, String> {
    let generation = applied.generation;
    let mut event = AuditEvent::new(
        "generation.activated",
        Principal::Kernel,
        format!(
            "generation {generation}: change {} applied",
            change.change()
        ),
    );
    event.generation = Some(generation);
    event.change = Some(change.change());
    event.session = change.proposal().session;
    event.data = json!({
        "generation": generation,
        "previous": applied.previous,
        "change": change.change(),
        "approval": change.approval(),
        "by": change.by().principal(),
        "tainted": change.tainted(),
        "view": applied.view,
        "warnings": applied.warnings,
    });
    audit
        .append(event, Durability::Sync, now)
        .await
        .map_err(|e| e.to_string())
}
