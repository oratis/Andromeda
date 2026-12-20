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
//! - rolled back: [`VERIFICATION_FAILED`], `rolled_back` (a rollback whose
//!   own verification failed too is said so: it stays current, for a
//!   person);
//! - not verified and not rolled back: [`VERIFICATION_UNRECOVERED`] with
//!   the generation, `applied` unverified, the kernel context naming it;
//! - switched but `generation.activated` refused twice: the same answer,
//!   and not settled: the journal stays, so the kernel is not reloaded and
//!   later applies meet `recovery_pending` until the next start, which
//!   records the activation (#345);
//! - superseded by another activation: `generation_conflict`;
//! - T08-8 refused (`drift_pending`, `generation_conflict`, …): its code,
//!   nothing switched;
//! - before steps 13 and 14 have parts to reload ([`PartsCell`] empty):
//!   [`COMPONENTS_NOT_READY`], the change still `approved`;
//! - while the start's verification runs ([`PartsCell::start_verifying`]):
//!   [`START_VERIFICATION_PENDING`] (409 `generation_conflict`), nothing
//!   moved, the change still `approved` (coordinator, 2026-12-14, #467).
//!
//! **Packages:** T08-10's package step runs through the executor
//! (`crate::packages::ExecPackages`). Only without an executor service is a
//! change that touches `packages.toml` refused before it moves
//! ([`Applier::unwired_part`]: 503 `apply_unavailable`,
//! `details.part: "packages"`), staying `approved`, untouched; the check in
//! `run` is a second line: without the step the change could not run, and a
//! rollback could not undo what a package step installed.

use std::os::unix::fs::MetadataExt as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use andromeda_core::{GenerationId, Paths, Principal};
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
    START_VERIFICATION_PENDING, VERIFICATION_FAILED, VERIFICATION_UNRECOVERED,
};

/// The parts an activation reloads, once `serve` has them (steps 13 and
/// 14; `Booted::set_parts`), and whether the start's verification is in
/// flight. Shared between the kernel and its applier.
#[derive(Clone, Default)]
pub struct PartsCell {
    parts: Arc<RwLock<Option<Arc<dyn Parts>>>>,
    start_verifying: Arc<AtomicBool>,
}

impl std::fmt::Debug for PartsCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartsCell")
            .field("ready", &self.get().is_some())
            .field("start_verifying", &self.start_verification_pending())
            .finish()
    }
}

impl PartsCell {
    /// From now on, applies reload and verify through `parts`.
    pub fn set(&self, parts: Arc<dyn Parts>) {
        *self.parts.write().unwrap_or_else(PoisonError::into_inner) = Some(parts);
    }

    fn get(&self) -> Option<Arc<dyn Parts>> {
        self.parts
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The start's verification begins (`Booted::verify_at_start`, before
    /// the listeners serve): until the guard is dropped, with the
    /// verification's task however it ends, applies answer
    /// [`START_VERIFICATION_PENDING`]. It holds no journal, so this is what
    /// keeps an operator's apply or rollback out meanwhile (coordinator,
    /// 2026-12-14, #467).
    #[must_use]
    pub fn start_verifying(&self) -> StartVerifying {
        self.start_verifying.store(true, Ordering::SeqCst);
        StartVerifying(Arc::clone(&self.start_verifying))
    }

    /// Whether the start's verification is in flight.
    #[must_use]
    pub fn start_verification_pending(&self) -> bool {
        self.start_verifying.load(Ordering::SeqCst)
    }
}

/// While held, the start's verification is in flight
/// ([`PartsCell::start_verifying`]).
#[derive(Debug)]
pub struct StartVerifying(Arc<AtomicBool>);

impl Drop for StartVerifying {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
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

    /// [`START_VERIFICATION_PENDING`] while the start's verification runs:
    /// nothing may activate then, an apply or a rollback alike.
    fn refuse_while_start_verifies(&self) -> Result<(), ApplyFailure> {
        if self.parts.start_verification_pending() {
            return Err(failure(
                START_VERIFICATION_PENDING,
                "the current generation's verification at the start is running: nothing \
                 activates until it is done; apply it again shortly",
            ));
        }
        Ok(())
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
        self.refuse_while_start_verifies()?;
        if self.packages.is_none() && touches_packages(change.proposal()) {
            return Err(failure(
                APPLY_NOT_WIRED,
                "a change to packages.toml cannot be applied here: the executor service is \
                 not open, so andromedad has no package step (T08-10)",
            ));
        }
        let store = GenerationStore::open(&self.paths.generations_dir())
            .map_err(|e| failure("internal", format!("the generation store: {e}")))?;
        let layout = layout(&self.paths)?;
        let packages = self.package_step();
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
            // Whether the switch happened is unknown (a panic after step
            // 7): never "not applied" (ADR 0007). Unverified without a
            // generation keeps the change `applying`, for step 8's
            // recovery to settle from the store (#378 review).
            .map_err(|e| {
                tracing::error!(change = %change.change(), error = %e, "the apply did not finish: the change stays applying");
                ApplyFailure {
                    code: VERIFICATION_UNRECOVERED.into(),
                    message: format!("the apply did not finish ({e}): whether it switched is unknown"),
                    activated: None,
                }
            })?
            .map_err(|e| failure(e.code(), e.to_string()))?
        };
        let event = activated_event(change, &applied);
        self.settle_activation(&*parts, store, layout, packages, &applied, event, now)
            .await
    }

    /// T08-10's package step over the executor, or none.
    fn package_step(&self) -> Arc<dyn PackageStep + Send + Sync> {
        match &self.packages {
            Some(step) => Arc::clone(step) as Arc<dyn PackageStep + Send + Sync>,
            None => Arc::new(NoPackages),
        }
    }

    /// `POST /v2/generations/rollback` (T08 §4.10): T08-11's `rollback`
    /// (generation N+1 with `to`'s overlay, proposed by `by`, the package
    /// step included), then the same tail as an apply: `generation.activated`
    /// (`source: "rollback"`), settle (reload, verify, acknowledge; a
    /// rollback whose verification fails is rolled back in turn), and the
    /// same answers.
    async fn rollback(
        &self,
        to: GenerationId,
        by: Principal,
        now: DateTime<Utc>,
    ) -> Result<Activated, ApplyFailure> {
        let Some(parts) = self.parts.get() else {
            return Err(failure(
                COMPONENTS_NOT_READY,
                "the kernel's parts an activation reloads are not up yet (startup steps 13 \
                 and 14): roll back again once the kernel serves",
            ));
        };
        // The start's verification holds no journal: nothing activates
        // meanwhile, a rollback no more than an apply (#467).
        self.refuse_while_start_verifies()?;
        // The endpoint table admits only a person (00 §4.3); anyone else
        // here is a wiring error, refused before anything moves.
        let proposer = match by {
            Principal::Operator => "operator",
            Principal::Host => "host",
            Principal::Harness | Principal::Tool | Principal::Kernel | Principal::Viewer => {
                return Err(failure(
                    "internal",
                    "a rollback is a person's: the operator's or the host's",
                ));
            }
        };
        let store = GenerationStore::open(&self.paths.generations_dir())
            .map_err(|e| failure("internal", format!("the generation store: {e}")))?;
        let layout = layout(&self.paths)?;
        let packages = self.package_step();
        let applied = {
            let (store, layout, packages) = (store.clone(), layout.clone(), Arc::clone(&packages));
            tokio::task::spawn_blocking(move || {
                apply::rollback(
                    &store,
                    &layout,
                    &apply::Rollback { to, proposer, now },
                    &*packages,
                )
            })
            .await
            // As for an apply: whether it switched is unknown, never "not
            // rolled back" (ADR 0007).
            .map_err(|e| ApplyFailure {
                code: VERIFICATION_UNRECOVERED.into(),
                message: format!(
                    "the rollback did not finish ({e}): whether it switched is unknown"
                ),
                activated: None,
            })?
            .map_err(|e| failure(e.code(), e.to_string()))?
        };
        let event = rollback_event(to, by, &applied);
        self.settle_activation(&*parts, store, layout, packages, &applied, event, now)
            .await
    }

    /// What follows the switch, for an apply and a rollback alike:
    /// `event` (`generation.activated`) recorded, then T04-11's settle.
    #[allow(clippy::too_many_arguments)] // one activation's parts
    async fn settle_activation(
        &self,
        parts: &dyn Parts,
        store: GenerationStore,
        layout: ApplyLayout,
        packages: Arc<dyn PackageStep + Send + Sync>,
        applied: &Applied,
        event: AuditEvent,
        now: DateTime<Utc>,
    ) -> Result<Activated, ApplyFailure> {
        let activated = Activated {
            generation: applied.generation,
            previous: applied.previous,
        };
        // Recorded before anything acknowledges the journal (T08 §4.8 step
        // 7), tried twice. Still refused (the audit log has failed, which
        // health shows), the activation is not settled, which would
        // acknowledge the journal and lose the record for good: the journal
        // stays for step 8's recovery to record it, and the context names
        // the generation, which is current (#378 re-review).
        let mut recorded = record(&self.audit, event.clone(), now).await;
        if recorded.is_err() {
            recorded = record(&self.audit, event, now).await;
        }
        if let Err(e) = recorded {
            tracing::error!(generation = %applied.generation, error = %e, "generation.activated could not be recorded: the journal stays for the next start");
            parts.settled(applied.generation);
            return Err(ApplyFailure {
                code: VERIFICATION_UNRECOVERED.into(),
                message: format!(
                    "generation {} is current but its activation could not be audited ({e}): \
                     it is not verified, and the next start records it",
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
            // apt waits for the next start when the run deferred it: read
            // from the run's own report, not asked of the channel again,
            // which may have changed since (#380 review).
            apt_deferred: applied
                .packages
                .as_ref()
                .is_some_and(|(_, run)| deferred_apt(run)),
        };
        let settled = activation::settle(&settle, parts, applied, now).await;
        answer(settled, activated, parts)
    }
}

/// Whether the package run deferred an apt step to the next start, by its
/// report. One that cannot be read is taken as not deferred: the apt
/// installs are then checked as present, and fail verification, the safe
/// side.
fn deferred_apt(run: &andromeda_harness::apply::PackageRun) -> bool {
    use andromeda_harness::package_apply::{ApplyReport, Step};
    serde_json::from_value::<ApplyReport>(run.0.clone()).is_ok_and(|report| {
        report
            .deferred
            .iter()
            .any(|s| matches!(s, Step::Apt { .. }))
    })
}

/// The change service's answer for how the activation settled (T08-9).
/// A generation left current with its verification failed is the person's
/// item (T04-12's owner, 2026-12-13): its own failed `verify` record in
/// `meta.json`, which `settle` wrote, gone when another generation becomes
/// current. No safe mode, no marker, no runtime rollback of its own (the
/// port stays `NoRollback`, T04 §4.6). What the next start does with it
/// (step 8, `start_recovery::failed_current`):
/// - a change's generation (`Unrecovered`) is rolled back where it can be,
///   but the change's record still says `applied`: a known gap, closed by
///   step 8's PR (the record settled `rolled_back`);
/// - a rollback whose own verification failed (`RolledBack`, `again`
///   failed) is not a change's: it stays current, and the health check
///   shows it (`generation.current_verified: false`, `degraded`, #385).
fn answer(
    settled: Settled,
    activated: Activated,
    parts: &dyn Parts,
) -> Result<Activated, ApplyFailure> {
    match settled {
        Settled::Verified(_) => Ok(activated),
        Settled::RolledBack {
            failed,
            generation,
            again,
        } => {
            // `settle` has the context name the rollback either way.
            let message = if again.result.ok {
                format!(
                    "rolled back to generation {generation}: {}",
                    failures(&failed)
                )
            } else {
                tracing::error!(%generation, "the rollback failed its own verification: it stays current, for a person");
                format!(
                    "rolled back to generation {generation}, whose own verification failed too \
                     ({}): it stays current, for a person; the change failed: {}",
                    failures(&again),
                    failures(&failed)
                )
            };
            Err(failure(VERIFICATION_FAILED, message))
        }
        Settled::Unrecovered { failed, why } => {
            // Current although not verified: the context names it, or every
            // later proposal meets `generation_conflict` until a restart
            // (#378 review). Its failed verification is the person's item.
            parts.settled(activated.generation);
            tracing::error!(generation = %activated.generation, %why, "the generation failed its verification and was not rolled back: it stays current, for a person");
            Err(ApplyFailure {
                code: VERIFICATION_UNRECOVERED.into(),
                message: format!("{why}: {}", failures(&failed)),
                activated: Some(activated),
            })
        }
        Settled::Superseded { failed, current } => Err(failure(
            "generation_conflict",
            format!(
                "generation {current} became current meanwhile, so nothing was rolled back: {}",
                failures(&failed)
            ),
        )),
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

    fn roll_back(
        &self,
        to: GenerationId,
        by: Principal,
        now: DateTime<Utc>,
    ) -> PortFuture<'_, Result<Activated, ApplyFailure>> {
        Box::pin(self.rollback(to, by, now))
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
/// Append `event`, synced.
async fn record(audit: &AuditLog, event: AuditEvent, now: DateTime<Utc>) -> Result<u64, String> {
    audit
        .append(event, Durability::Sync, now)
        .await
        .map_err(|e| e.to_string())
}

/// `generation.activated` for a person's rollback to `to` (T08 §4.10).
fn rollback_event(to: GenerationId, by: Principal, applied: &Applied) -> AuditEvent {
    let generation = applied.generation;
    let mut event = AuditEvent::new(
        "generation.activated",
        Principal::Kernel,
        format!("generation {generation}: rolled back to generation {to}"),
    );
    event.generation = Some(generation);
    event.data = json!({
        "generation": generation,
        "previous": applied.previous,
        "source": "rollback",
        "to": to,
        "by": by,
        "view": applied.view,
        "warnings": applied.warnings,
    });
    event
}

/// `generation.activated` for an applied change.
fn activated_event(change: &ApprovedChange, applied: &Applied) -> AuditEvent {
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
        "source": "change",
        "change": change.change(),
        "approval": change.approval(),
        "by": change.by().principal(),
        "tainted": change.tainted(),
        "view": applied.view,
        "warnings": applied.warnings,
    });
    event
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use andromeda_core::GenerationId;
    use andromeda_harness::store::VerifyResult;

    use super::*;
    use crate::reload::Verification;

    /// Settle checks apt installs as present unless the run's own report
    /// deferred them.
    #[test]
    fn apt_is_deferred_when_the_report_says_so() {
        use andromeda_harness::apply::PackageRun;
        use andromeda_harness::package_apply::{ApplyReport, Step};
        let run = |report: &ApplyReport| PackageRun(serde_json::to_value(report).unwrap());
        let apt = Step::Apt {
            operation: andromeda_executor::proto::AptOperation::Install,
            packages: vec!["ripgrep".into()],
        };
        let deferred = ApplyReport {
            deferred: vec![apt],
            ..ApplyReport::default()
        };
        assert!(deferred_apt(&run(&deferred)));
        assert!(!deferred_apt(&run(&ApplyReport::default())));
        assert!(!deferred_apt(&PackageRun(
            serde_json::json!({"unknown": 1})
        )));
    }

    /// Records what the context was told is current.
    #[derive(Default)]
    struct Context(Mutex<Vec<GenerationId>>);

    impl Parts for Context {
        fn ports(&self, _: GenerationId) -> Box<dyn crate::activation::Ports + '_> {
            unreachable!("answer reloads nothing")
        }

        fn settled(&self, generation: GenerationId) {
            self.0.lock().unwrap().push(generation);
        }
    }

    fn g(n: u64) -> GenerationId {
        GenerationId::new(n).unwrap()
    }

    fn verification(ok: bool, failure: &str) -> Verification {
        Verification {
            result: VerifyResult {
                ok,
                checks: Vec::new(),
            },
            failures: if ok {
                Vec::new()
            } else {
                vec![(failure.into(), "it failed".into())]
            },
            lisa_restarted: false,
            not_run: Vec::new(),
        }
    }

    fn activated() -> Activated {
        Activated {
            generation: g(3),
            previous: g(2),
        }
    }

    /// #378 review blocker: a generation left current although its
    /// verification failed (no rollback) is answered with the generation,
    /// so the change is `applied`, unverified, and the context names it:
    /// otherwise every later proposal is a `generation_conflict`.
    #[test]
    fn an_unrecovered_activation_keeps_the_generation_named() {
        let context = Context::default();
        let refused = answer(
            Settled::Unrecovered {
                failed: verification(false, "reload.schedules"),
                why: "the rollback met LISA's writes".into(),
            },
            activated(),
            &context,
        )
        .unwrap_err();
        assert_eq!(refused.code, VERIFICATION_UNRECOVERED);
        assert_eq!(refused.activated, Some(activated()));
        assert!(
            refused.message.contains("reload.schedules"),
            "{}",
            refused.message
        );
        assert_eq!(*context.0.lock().unwrap(), [g(3)]);
    }

    /// A rollback whose own verification failed is said so, not reported
    /// as a plain rollback; a rollback that verified is.
    #[test]
    fn a_rollback_that_failed_too_is_said_so() {
        let context = Context::default();
        let rolled_back = |again_ok| {
            answer(
                Settled::RolledBack {
                    failed: verification(false, "reload.schedules"),
                    generation: g(4),
                    again: verification(again_ok, "policy.load"),
                },
                activated(),
                &context,
            )
            .unwrap_err()
        };
        let plain = rolled_back(true);
        assert_eq!(plain.code, VERIFICATION_FAILED);
        assert!(!plain.message.contains("failed too"), "{}", plain.message);
        let twice = rolled_back(false);
        assert_eq!(twice.code, VERIFICATION_FAILED);
        assert!(twice.message.contains("failed too") && twice.message.contains("policy.load"));
        assert_eq!(
            context.0.lock().unwrap().len(),
            0,
            "settle names the rollback"
        );
    }

    /// Superseded by another activation: `generation_conflict`, nothing
    /// claimed as current.
    #[test]
    fn a_superseded_activation_is_a_generation_conflict() {
        let context = Context::default();
        let refused = answer(
            Settled::Superseded {
                failed: verification(false, "reload.schedules"),
                current: g(5),
            },
            activated(),
            &context,
        )
        .unwrap_err();
        assert_eq!(refused.code, "generation_conflict");
        assert_eq!(refused.activated, None);
        assert_eq!(context.0.lock().unwrap().len(), 0);
    }
}
