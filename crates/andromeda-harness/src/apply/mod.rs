//! Applying an approved change (T08 §4.8, T08-8).
//!
//! [`apply`] holds `generations/.lock` throughout and runs:
//! - the digest check of step 1;
//! - the compare-and-swap of step 2 (`current` must be the change's base);
//! - generation N+1 (step 3);
//! - the package diff through [`PackageStep`] (step 4, T08-10);
//! - the Andromeda domain materialized under `harness.d/` (step 5);
//! - the LISA domain aligned under a journal (step 6);
//! - the `harness` link and `current` switched (step 7).
//!
//! It returns the parts the switch affects (§4.8 reload table, T04 §4.6)
//! for step 8. The change's states (approved, applied, superseded,
//! `rolled_back`) are T08-7's; verification (step 9) is T08-9's.
//!
//! Invariant: the tracked content on disk is that of the generation
//! `current` names. Before step 7 every failure puts back what it changed
//! and discards N+1. [`recover`] finishes the job after a crash: it aligns
//! the paths of an unfinished journal to `current`, whichever side of the
//! switch the crash fell on.
//!
//! The drift scan (§4.9, T08-13) is here too: [`scan`], then [`adopt`],
//! [`revert`] and [`repair_view`] for what it finds.

mod drift;
mod history;
mod journal;
mod lisa;
mod rescue;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use andromeda_core::{ChangeId, GenerationId, HarnessKind, Paths};
use chrono::{DateTime, Utc};

pub use drift::{
    Adopted, Drift, Found, Reverted, Reverts, UnnamedEntry, adopt, remove_unnamed, repair_view,
    revert, scan,
};
pub use history::{
    Fallback, FallbackGate, Observation, Rollback, SafeMode, fallback_at_start, mark_good,
    mark_observed, mark_observed_if_current, observation, rollback, rollback_if_current,
    rollback_unverified, set_pin,
};
pub use journal::{JOURNAL, Journal, PackageRun, Phase};
pub use lisa::{Groups, LisaError};
pub use rescue::{
    clear_untracked_lisa, recover_leaving_packages, reset_routes, rollback_leaving_packages,
    tracked_lisa_paths, untracked_lisa,
};

use crate::change::{ChangeError, Operation, Proposal, classify_path};
use crate::store::{
    Digest, Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source, StoreError, StoreLock,
};
use crate::view::{Layout, ViewError, activate, linked_generation, materialize};
use crate::{PackageDiff, PackagesToml};

/// Where an apply reads and writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyLayout {
    /// The factory layers and `harness.d/`.
    pub view: Layout,
    /// `LISA_HOME`, the LISA domain's root.
    pub lisa_home: PathBuf,
    /// `kernel/changes`, where the journals go.
    pub changes: PathBuf,
    /// The groups LISA-domain files get.
    pub groups: Groups,
}

impl ApplyLayout {
    #[must_use]
    pub fn of(paths: &Paths, groups: Groups) -> Self {
        Self {
            view: Layout::of(paths),
            lisa_home: paths.lisa_home(),
            changes: paths.changes_dir(),
            groups,
        }
    }
}

/// Step 4: install and remove what the change does to `packages.toml`.
/// T08-10 implements it over the executor's package channel; its runner is
/// async, and the daemon bridges it with a blocking call (the store lock is
/// held throughout an apply by design, §4.8).
pub trait PackageStep {
    /// Run `diff` for `change`, which becomes generation `generation`.
    ///
    /// `record` writes the report so far into the apply's journal: the
    /// step calls it before its first install (with what each package was
    /// before), and before and after every run, naming the run in progress
    /// (T08-10's `apply_recorded`), so a crash in the middle leaves what a
    /// recovery needs to undo it, and which run it may have cut short (#225
    /// review, #243 re-review). A step whose `record` fails stops before its
    /// next run.
    ///
    /// # Errors
    /// Why it failed, with T08-10's report of what it did before failing,
    /// so the apply can undo that before it stops.
    fn run(
        &self,
        change: &ChangeId,
        generation: GenerationId,
        diff: &PackageDiff,
        record: &mut dyn FnMut(&PackageRun) -> Result<(), String>,
    ) -> Result<PackageRun, PackageFailure>;

    /// Undo what `run` reported, best-effort (T08-10: removes only the
    /// packages that run newly installed). Returns the packages it left as
    /// they are for the operator: those of the run that failed, or of the
    /// run that was in progress when `run` was recorded (T08-10's
    /// `uncertain`), which may be half installed.
    ///
    /// # Errors
    /// What could not be undone; the caller reports it.
    fn undo(
        &self,
        change: &ChangeId,
        generation: GenerationId,
        run: &PackageRun,
    ) -> Result<Vec<String>, String>;
}

/// A package step that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFailure {
    pub why: String,
    /// What the step did before it failed, for [`PackageStep::undo`].
    pub partial: Option<PackageRun>,
}

/// For a deployment without a package channel: any package change fails.
/// Not for recovering a journal a real package step wrote: its undo
/// reports nothing left behind; direct mode has
/// [`recover_leaving_packages`] (#339 review).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPackages;

impl PackageStep for NoPackages {
    fn run(
        &self,
        _: &ChangeId,
        _: GenerationId,
        _: &PackageDiff,
        _: &mut dyn FnMut(&PackageRun) -> Result<(), String>,
    ) -> Result<PackageRun, PackageFailure> {
        Err(PackageFailure {
            why: "this deployment has no package channel".into(),
            partial: None,
        })
    }

    fn undo(&self, _: &ChangeId, _: GenerationId, _: &PackageRun) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
}

/// An approved change to apply. The caller (T08-7) has checked that the
/// change is `approved` and that the approval record names
/// `expected_digest`; `apply` binds the content to it.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub change: &'a ChangeId,
    pub proposal: &'a Proposal,
    /// The digest the approval names (`expected_digest`).
    pub expected_digest: &'a Digest,
    /// The proposing session was tainted (§4.9).
    pub tainted: bool,
    pub now: DateTime<Utc>,
}

/// What the switch changed, for reloading (§4.8 step 8, T04 §4.6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Affected {
    /// Every kind of component whose content changed.
    pub kinds: BTreeSet<HarnessKind>,
    /// `services/<name>.toml` that appeared, disappeared or changed.
    pub services_added: Vec<String>,
    pub services_removed: Vec<String>,
    pub services_changed: Vec<String>,
    /// A LISA-domain path whose change needs `lisa` restarted (T11 §4.12).
    pub restart_lisa: bool,
    /// `channels.json` changed: the channel services restart.
    pub restart_channels: bool,
}

/// A change that is now current. The caller records the activation
/// (`generation.activated`), then calls [`acknowledge`]; until then the
/// journal stays, and [`recover`] reports an activation not acknowledged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// Names the journal: pass it to [`acknowledge`] once the activation is
    /// recorded. A rollback makes its own.
    pub change: ChangeId,
    pub generation: GenerationId,
    pub previous: GenerationId,
    /// The `harness.d/` directory the link names.
    pub view: String,
    pub affected: Affected,
    /// What step 4 ran, when `packages.toml` changed, and its report.
    pub packages: Option<(PackageDiff, PackageRun)>,
    /// Problems after the switch (pruning old views): the change is
    /// applied regardless; they go into the audit record.
    pub warnings: Vec<String>,
}

/// Why an apply did not happen. Up to step 7 nothing of it remains.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("the approval names digest {expected}, the change is {actual}")]
    DigestMismatch { expected: Digest, actual: Digest },
    #[error("the current generation is {current:?}, the change is based on {base}")]
    GenerationConflict {
        base: GenerationId,
        current: Option<GenerationId>,
    },
    /// Tracked LISA files are not what the current generation says; the
    /// drift scan (§4.9) adopts or reverts them first.
    #[error("tracked LISA files differ from generation {generation}: {}", paths.join(", "))]
    Drift {
        generation: GenerationId,
        paths: Vec<String>,
    },
    /// An apply was interrupted: [`recover`] runs first.
    #[error("an interrupted apply is not recovered yet: {0}")]
    RecoveryPending(String),
    #[error("packages: {0}")]
    Packages(String),
    #[error("generation {0} does not exist")]
    UnknownGeneration(GenerationId),
    #[error("generation {0} is current already")]
    NothingToRollBack(GenerationId),
    /// [`reset_routes`]: the overlay has neither models file.
    #[error("generation {0} overlays no models file: they have the factory content already")]
    NothingToReset(GenerationId),
    #[error(transparent)]
    Lisa(#[from] LisaError),
    /// Undoing a failed step failed too. The journal stays, and
    /// [`recover`] finishes at the next start.
    #[error("{failed}; undoing it failed as well: {undo}")]
    Unrecovered { failed: String, undo: String },
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    View(#[from] ViewError),
    #[error(transparent)]
    Change(#[from] ChangeError),
    /// The factory's system skills (`defaults/lisa-plugin/system-skills/`)
    /// are missing: a broken image. Nothing under `skills/andromeda-*` is
    /// judged without them (ADR 0007, #370 review), or a scan would delete
    /// what P3 wrote.
    #[error("{}: the factory's system skills are missing (a broken install)", .0.display())]
    SystemSkillsMissing(PathBuf),
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl ApplyError {
    /// The code the API answers with (T08 §4.8, §4.12).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::DigestMismatch { .. } => "approval_digest_mismatch",
            Self::GenerationConflict { .. } => "generation_conflict",
            Self::Drift { .. } | Self::Lisa(LisaError::Drift { .. }) => "drift_pending",
            Self::RecoveryPending(_) => "recovery_pending",
            Self::Packages(_) => "package_failed",
            Self::UnknownGeneration(_) => "generation_unknown",
            Self::NothingToRollBack(_) => "nothing_to_roll_back",
            Self::NothingToReset(_) => "nothing_to_reset",
            Self::SystemSkillsMissing(_) => "system_skills_missing",
            Self::Lisa(LisaError::Unsafe { .. } | LisaError::NotTracked { .. }) => {
                "lisa_tree_unsafe"
            }
            Self::Change(err) => err.code(),
            Self::Lisa(LisaError::Io { .. } | LisaError::ModeNotApplied { .. })
            | Self::Unrecovered { .. }
            | Self::Store(_)
            | Self::View(_)
            | Self::Io { .. } => "internal",
        }
    }
}

fn io_at(path: &Path) -> impl FnOnce(std::io::Error) -> ApplyError + '_ {
    move |source| ApplyError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Refuse while an interrupted apply waits for [`recover`]: the invariant
/// (disk = `current`) does not hold until it ran.
pub(crate) fn no_journal(layout: &ApplyLayout) -> Result<(), ApplyError> {
    let pending = journal::pending(&layout.changes).map_err(io_at(&layout.changes))?;
    match pending.first() {
        None => Ok(()),
        Some((_, j)) => Err(ApplyError::RecoveryPending(format!(
            "change {} from generation {} to {}",
            j.change, j.from, j.to
        ))),
    }
}

/// Apply `request` (steps 1–7). See the module documentation.
///
/// # Errors
/// See [`ApplyError`]. Nothing of a failed apply remains, except after
/// [`ApplyError::Unrecovered`], which [`recover`] completes.
pub fn apply(
    store: &GenerationStore,
    layout: &ApplyLayout,
    request: &Request<'_>,
    packages: &dyn PackageStep,
) -> Result<Applied, ApplyError> {
    let proposal = request.proposal;
    // Step 1, the digest: the approval's, and the content's own.
    let actual = proposal.content_digest();
    if actual != *request.expected_digest || proposal.digest != actual {
        return Err(ApplyError::DigestMismatch {
            expected: request.expected_digest.clone(),
            actual,
        });
    }
    let lock = store.lock()?;
    no_journal(layout)?;
    // Step 2.
    let current = store.pointers()?.current;
    if current != Some(proposal.base_generation) {
        return Err(ApplyError::GenerationConflict {
            base: proposal.base_generation,
            current,
        });
    }
    let previous = proposal.base_generation;
    let base = store.manifest(previous)?;
    let generation = store.next_id()?;
    let manifest = Manifest {
        generation,
        factory_digest: base.factory_digest.clone(),
        entries: next_entries(&layout.view, &base, &proposal.operations)?,
    };
    let meta = meta_of(request, previous, generation);
    activate_new(
        &Current {
            store,
            lock: &lock,
            layout,
            generation: previous,
            manifest: &base,
            damaged: false,
        },
        request.change,
        &manifest,
        &meta,
        Packages::Run(packages),
    )
}

/// The generation an activation starts from, with the lock held.
pub(crate) struct Current<'a> {
    pub store: &'a GenerationStore,
    pub lock: &'a StoreLock,
    pub layout: &'a ApplyLayout,
    pub generation: GenerationId,
    pub manifest: &'a Manifest,
    /// Its objects are missing or do not match (F07 §4.1's "cannot be
    /// materialized"): only a rollback sets it. What it held cannot be
    /// read, so each path it cannot say counts as changed, and a LISA path's
    /// `before` is what is on disk (T08 §4.10).
    pub damaged: bool,
}

/// Whether an activation runs the package step.
#[derive(Clone, Copy)]
pub(crate) enum Packages<'a> {
    /// Step 4 runs the package diff through this step.
    Run(&'a dyn PackageStep),
    /// What is installed stays as it is (§4.10: a fallback at start). No
    /// step 4, and nothing about packages in the journal: a recovery has no
    /// report to hand to an undo (#244 re-review: the fallback's own report
    /// went to T08-10's undo, which could not read it).
    Leave,
}

/// Steps 3–7 for a new generation whose manifest and meta are made. The
/// LISA preflight, the package diff and the affected parts come first,
/// before anything is written; `change` names the journal.
pub(crate) fn activate_new(
    from: &Current<'_>,
    change: &ChangeId,
    manifest: &Manifest,
    meta: &Meta,
    packages: Packages<'_>,
) -> Result<Applied, ApplyError> {
    let (store, layout, previous, base) = (from.store, from.layout, from.generation, from.manifest);
    let disk = from.damaged.then_some(layout.lisa_home.as_path());
    let changes = lisa_changes(store, &layout.view, base, manifest, disk)?;
    let drifted = lisa::preflight(&layout.lisa_home, &changes)?;
    if !drifted.is_empty() {
        return Err(ApplyError::Drift {
            generation: previous,
            paths: drifted,
        });
    }
    finish(from, change, manifest, meta, &changes, packages)
}

/// Steps 3–7 once the LISA paths to align are known: `changes`, or none
/// when the LISA domain holds the new content already (adopted drift).
/// The package diff and the affected parts come first, before anything is
/// written.
pub(crate) fn finish(
    from: &Current<'_>,
    change: &ChangeId,
    manifest: &Manifest,
    meta: &Meta,
    changes: &[lisa::Change],
    packages: Packages<'_>,
) -> Result<Applied, ApplyError> {
    let (store, layout, previous, base) = (from.store, from.layout, from.generation, from.manifest);
    let generation = manifest.generation;
    let (package_diff, packages) = match packages {
        Packages::Run(step) => (package_diff(store, &layout.view, base, manifest)?, step),
        Packages::Leave => (None, &NoPackages as &dyn PackageStep),
    };
    // Computed before the switch: after it, only the switch itself may fail
    // the apply.
    let affected = affected(store, &layout.view, base, manifest, from.damaged)?;
    // Step 3, and the journal from here on: from now on things change
    // outside the store.
    store.write(from.lock, manifest, meta)?;
    let mut run = Run {
        store,
        lock: from.lock,
        layout,
        packages,
        changes,
        journal: journal::Journal {
            change: *change,
            from: previous,
            to: generation,
            phase: Phase::Written,
            paths: changes.iter().map(|c| c.path.clone()).collect(),
            packages_planned: package_diff.as_ref().map(planned).unwrap_or_default(),
            packages: None,
        },
        journal_path: PathBuf::new(),
        view: None,
        written: Vec::new(),
    };
    match run.journal(Phase::Written) {
        Ok(()) => {}
        Err(err) => {
            store.discard(from.lock, generation)?;
            return Err(err);
        }
    }
    let package_run = match run.steps(package_diff.as_ref()) {
        Ok(package_run) => package_run,
        Err(failed) => return Err(run.undo(failed)),
    };
    // Step 7.
    let before_link = linked_generation(&layout.view)?.map(|(_, n)| n);
    let name = run.view.clone().unwrap_or_default();
    let switched = activate(from.lock, &layout.view, &name)
        .map_err(ApplyError::from)
        .and_then(|()| {
            store
                .set_current(from.lock, generation)
                .map_err(ApplyError::from)
        });
    if let Err(err) = switched {
        // The pointer may have been written before the error: then the
        // change is applied after all.
        if store.pointers()?.current != Some(generation) {
            if let Some(old) = &before_link
                && let Err(relink) = activate(from.lock, &layout.view, old)
            {
                return Err(ApplyError::Unrecovered {
                    failed: err.to_string(),
                    undo: format!("the link could not be put back: {relink}"),
                });
            }
            return Err(run.undo(err));
        }
    }
    let mut warnings = Vec::new();
    if let Err(err) = run.journal(Phase::Switched) {
        warnings.push(format!("journal: {err}"));
    }
    if let Err(err) =
        crate::view::prune(&layout.view, &[Some(name.as_str()), before_link.as_deref()])
    {
        warnings.push(format!("old views: {err}"));
    }
    Ok(Applied {
        change: *change,
        generation,
        previous,
        view: name,
        affected,
        packages: package_diff.zip(package_run),
        warnings,
    })
}

/// `<install|remove> <manager>:<name>`.
fn planned(diff: &PackageDiff) -> Vec<String> {
    let name = |manager: &andromeda_core::PackageManager| {
        serde_json::to_value(manager)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    };
    diff.install
        .iter()
        .map(|(m, e)| format!("install {}:{}", name(m), e.name))
        .chain(
            diff.remove
                .iter()
                .map(|(m, e)| format!("remove {}:{}", name(m), e.name)),
        )
        .collect()
}

/// An activation from step 3 on, with what to undo.
struct Run<'a> {
    store: &'a GenerationStore,
    lock: &'a StoreLock,
    layout: &'a ApplyLayout,
    packages: &'a dyn PackageStep,
    changes: &'a [lisa::Change],
    journal: journal::Journal,
    journal_path: PathBuf,
    /// The view made in step 5.
    view: Option<String>,
    /// LISA changes the forward pass wrote.
    written: Vec<usize>,
}

impl Run<'_> {
    fn journal(&mut self, phase: Phase) -> Result<(), ApplyError> {
        self.journal.phase = phase;
        self.journal_path = journal::write(&self.layout.changes, &self.journal)
            .map_err(io_at(&self.layout.changes))?;
        Ok(())
    }

    /// Steps 4–6. Returns the package report, if a package step ran.
    fn steps(
        &mut self,
        package_diff: Option<&PackageDiff>,
    ) -> Result<Option<PackageRun>, ApplyError> {
        let (store, layout) = (self.store, self.layout);
        let generation = self.journal.to;
        // Step 4.
        let mut package_run = None;
        if let Some(diff) = package_diff.filter(|d| !d.is_empty()) {
            self.journal(Phase::Packages)?;
            let change = self.journal.change;
            let packages = self.packages;
            // The step's progress goes into the journal as it happens, not
            // only once it returns (#225 review).
            let changes = &layout.changes;
            let journal = &mut self.journal;
            let path = &mut self.journal_path;
            let mut record = |run: &PackageRun| -> Result<(), String> {
                journal.packages = Some(run.clone());
                *path = journal::write(changes, journal).map_err(|err| err.to_string())?;
                Ok(())
            };
            match packages.run(&change, generation, diff, &mut record) {
                Ok(report) => {
                    self.journal.packages = Some(report.clone());
                    self.journal(Phase::Packages)?;
                    package_run = Some(report);
                }
                Err(failure) => {
                    if failure.partial.is_some() {
                        self.journal.packages = failure.partial;
                    }
                    return Err(ApplyError::Packages(failure.why));
                }
            }
        }
        // Step 5.
        self.view = Some(materialize(store, self.lock, &layout.view, generation)?);
        // Step 6.
        self.journal(Phase::Aligning)?;
        match lisa::forward(&layout.lisa_home, layout.groups, self.changes) {
            Ok(written) => self.written = written,
            Err((err, written)) => {
                self.written = written;
                return Err(err.into());
            }
        }
        Ok(package_run)
    }

    /// Put back what this apply did, newest first: the LISA paths it wrote,
    /// the packages it installed or removed, the view, generation N+1, and
    /// last the journal. Returns what to report: `failed`, or
    /// [`ApplyError::Unrecovered`] (the journal stays for [`recover`]).
    fn undo(&mut self, failed: ApplyError) -> ApplyError {
        let layout = self.layout;
        let mut problems = Vec::new();
        if let Err(err) = lisa::undo(
            &layout.lisa_home,
            layout.groups,
            self.changes,
            &self.written,
        ) {
            problems.push(format!("LISA domain: {err}"));
        }
        let mut failed = failed;
        if let Some(run) = &self.journal.packages {
            match self
                .packages
                .undo(&self.journal.change, self.journal.to, run)
            {
                Ok(left) if left.is_empty() => {}
                // The run that failed may be half done: named with the
                // failure, for the operator.
                Ok(left) => {
                    failed = ApplyError::Packages(format!(
                        "{failed}; left as they are for the operator: {}",
                        left.join(", ")
                    ));
                }
                Err(err) => problems.push(format!("packages: {err}")),
            }
        }
        if let Some(name) = &self.view
            && let Err(err) = crate::view::remove_view(&layout.view, name)
        {
            problems.push(format!("view: {err}"));
        }
        if let Err(err) = self.store.discard(self.lock, self.journal.to) {
            problems.push(format!("generation {}: {err}", self.journal.to));
        }
        if !problems.is_empty() {
            return ApplyError::Unrecovered {
                failed: failed.to_string(),
                undo: problems.join("; "),
            };
        }
        if !self.journal_path.as_os_str().is_empty()
            && let Err(err) = journal::remove(&self.journal_path)
        {
            return ApplyError::Unrecovered {
                failed: failed.to_string(),
                undo: format!("journal: {err}"),
            };
        }
        failed
    }
}

/// The caller recorded the activation of `change` (`generation.activated`):
/// the journal goes.
///
/// # Errors
/// The journal cannot be removed.
pub fn acknowledge(layout: &ApplyLayout, change: &ChangeId) -> Result<(), ApplyError> {
    let path = journal::path_of(&layout.changes, change);
    journal::remove(&path).map_err(io_at(&path))
}

/// Generation N+1's overlay: N's, with each operation applied. A delete
/// of an Andromeda-domain path the factory layer has is a whiteout;
/// otherwise it drops the overlay's entry.
fn next_entries(
    layout: &Layout,
    base: &Manifest,
    operations: &[Operation],
) -> Result<Vec<Entry>, ApplyError> {
    let mut entries: BTreeMap<(Domain, String), EntryOp> = base
        .entries
        .iter()
        .map(|e| ((e.domain, e.path.clone()), e.op.clone()))
        .collect();
    for op in operations {
        let key = (op.domain(), op.path().to_owned());
        match op {
            Operation::Put {
                mode, sha256, size, ..
            } => {
                let mode = u32::from_str_radix(mode, 8)
                    .ok()
                    .filter(|m| *m & !0o777 == 0)
                    .ok_or_else(|| {
                        ChangeError::Invalid(format!("mode {mode:?} of {}", op.path()))
                    })?;
                entries.insert(
                    key,
                    EntryOp::Put {
                        sha256: sha256.clone(),
                        mode,
                        size: *size,
                    },
                );
            }
            Operation::Delete { domain, path } => {
                let factory = *domain == Domain::Andromeda
                    && std::fs::symlink_metadata(layout.factory_harness.join(path))
                        .is_ok_and(|m| m.is_file());
                if factory {
                    entries.insert(key, EntryOp::Whiteout);
                } else {
                    entries.remove(&key);
                }
            }
        }
    }
    Ok(entries
        .into_iter()
        .map(|((domain, path), op)| Entry { domain, path, op })
        .collect())
}

fn meta_of(request: &Request<'_>, parent: GenerationId, generation: GenerationId) -> Meta {
    let proposal = request.proposal;
    Meta {
        generation,
        parent: Some(parent),
        created_at: request.now,
        source: match proposal.rollback_to {
            Some(to) => Source::Rollback { to },
            None => Source::Change {
                change: *request.change,
            },
        },
        // The proposal's own, sealed with it (T08-5).
        proposer: match proposal.proposer {
            crate::change::Submitter::Harness => "harness",
            crate::change::Submitter::Operator => "operator",
            crate::change::Submitter::System => "system",
        }
        .to_owned(),
        session: proposal.session,
        tainted: request.tainted,
        classification: Some(proposal.classification.clone()),
        title: proposal.title.clone(),
        verify: None,
        factory_conflicts: Vec::new(),
        marked_good_at: None,
    }
}

/// What `manifest` puts at a LISA-domain path on disk: its content, or a
/// kept root file's placeholder when it has none (T11 §4.12).
fn lisa_content(
    store: &GenerationStore,
    layout: &Layout,
    manifest: &Manifest,
    path: &str,
) -> Result<Option<(u32, Vec<u8>)>, ApplyError> {
    let content = crate::change::effective_content(store, layout, manifest, Domain::Lisa, path)?;
    Ok(lisa::on_disk(path, content))
}

/// The LISA-domain paths whose content differs between two generations.
/// `disk`, for a damaged `from` (a rollback from it): a path whose content
/// in `from` cannot be read takes what is on disk under it as `before`, so
/// the rollback writes the target's content and an undo puts back what was
/// there. Nothing can tell `lisa`'s own edits there from the damaged
/// generation's content: they are replaced, as the rescue means.
fn lisa_changes(
    store: &GenerationStore,
    layout: &Layout,
    from: &Manifest,
    to: &Manifest,
    disk: Option<&Path>,
) -> Result<Vec<lisa::Change>, ApplyError> {
    let paths: BTreeSet<&str> = from
        .entries
        .iter()
        .chain(&to.entries)
        .filter(|e| e.domain == Domain::Lisa)
        .map(|e| e.path.as_str())
        .collect();
    let mut out = Vec::new();
    for path in paths {
        let before = match (lisa_content(store, layout, from, path), disk) {
            (Ok(before), _) => before,
            (Err(_), Some(root)) => lisa::disk_content(root, path)?,
            (Err(e), None) => return Err(e),
        };
        let after = lisa_content(store, layout, to, path)?;
        if before != after {
            out.push(lisa::Change {
                path: path.to_owned(),
                before,
                after,
            });
        }
    }
    Ok(out)
}

/// The `packages.toml` diff, when the file's content changed. A side that
/// does not parse fails the apply: validation (T08-6) refuses such a
/// change before it is approved.
fn package_diff(
    store: &GenerationStore,
    layout: &Layout,
    from: &Manifest,
    to: &Manifest,
) -> Result<Option<PackageDiff>, ApplyError> {
    const FILE: &str = "packages.toml";
    let before = crate::change::effective_content(store, layout, from, Domain::Andromeda, FILE)?;
    let after = crate::change::effective_content(store, layout, to, Domain::Andromeda, FILE)?;
    if before == after {
        return Ok(None);
    }
    let parse = |side: Option<&(u32, Vec<u8>)>| -> Result<PackagesToml, ApplyError> {
        let Some((_, bytes)) = side else {
            return Ok(PackagesToml::default());
        };
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ApplyError::Packages(format!("{FILE} is not UTF-8")))?;
        PackagesToml::parse(text).map_err(|e| ApplyError::Packages(format!("{FILE}: {e}")))
    };
    let diff = PackagesToml::diff(&parse(before.as_ref())?, &parse(after.as_ref())?);
    Ok(Some(diff))
}

/// §4.8's reload table, from what differs between the two generations.
/// `damaged`: `from`'s content cannot be read (a rollback from a damaged
/// generation); a path it cannot say counts as changed.
fn affected(
    store: &GenerationStore,
    layout: &Layout,
    from: &Manifest,
    to: &Manifest,
    damaged: bool,
) -> Result<Affected, ApplyError> {
    let paths: BTreeSet<(Domain, &str)> = from
        .entries
        .iter()
        .chain(&to.entries)
        .map(|e| (e.domain, e.path.as_str()))
        .collect();
    let mut out = Affected::default();
    for (domain, path) in paths {
        let after = crate::change::effective_content(store, layout, to, domain, path)?;
        // `None`: not known (`from` is damaged), so changed.
        let before = match crate::change::effective_content(store, layout, from, domain, path) {
            Ok(before) => Some(before),
            Err(_) if damaged => None,
            Err(e) => return Err(e.into()),
        };
        if before.as_ref() == Some(&after) {
            continue;
        }
        if let Ok(class) = classify_path(domain, path) {
            out.kinds.insert(class.kind);
        }
        match domain {
            Domain::Andromeda => {
                let service = path
                    .strip_prefix("services/")
                    .and_then(|f| f.strip_suffix(".toml"))
                    .filter(|name| !name.contains('/'));
                if let Some(name) = service {
                    // Unknown before: a service there is restarted, or
                    // stopped when the target has none.
                    let list = match (&before, &after) {
                        (Some(None), _) => &mut out.services_added,
                        (_, None) => &mut out.services_removed,
                        _ => &mut out.services_changed,
                    };
                    list.push(name.to_owned());
                }
            }
            Domain::Lisa => {
                if let Ok(class) = andromeda_lisa::layout::classify(Path::new(path)) {
                    match class.restart {
                        andromeda_lisa::layout::Restart::Lisa => out.restart_lisa = true,
                        andromeda_lisa::layout::Restart::ChannelService => {
                            out.restart_channels = true;
                        }
                        andromeda_lisa::layout::Restart::None => {}
                    }
                }
            }
        }
    }
    Ok(out)
}

/// What [`recover`] found and did for one unfinished journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovered {
    pub journal: Journal,
    /// The generation the paths now hold: `current`.
    pub current: GenerationId,
    pub outcome: Recovery,
}

impl Recovered {
    /// The journal stays until the caller has recorded this and calls
    /// [`acknowledge`]: an activation, or a rollback whose packages may
    /// still be installed (its undo failed or left some for the operator).
    #[must_use]
    pub const fn awaits_acknowledge(&self) -> bool {
        matches!(
            self.outcome,
            Recovery::Activated
                | Recovery::RolledBack {
                    packages: PackagesBack::Failed(_) | PackagesBack::Unknown(_),
                    ..
                }
        )
    }
}

/// Which side of the switch an interrupted apply was on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovery {
    /// `to` became current: the apply finished, but its activation may not
    /// be recorded (`generation.activated`); the caller records it now.
    Activated,
    /// `to` never became current: the disk is back at `current`.
    RolledBack {
        /// `to` was discarded.
        discarded: bool,
        /// The `harness` link named `to`'s view and was switched back.
        relinked: bool,
        packages: PackagesBack,
    },
}

/// What recovery did about the package step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackagesBack {
    /// It had not started, or had nothing to do.
    NotRun,
    /// Its report was undone.
    Undone,
    /// These may be partly installed or removed, and are left for the
    /// operator: the step started but its report was never recorded (the
    /// packages it planned), or the undo left a run that was in progress
    /// or had failed (#243 re-review).
    Unknown(Vec<String>),
    /// The undo failed; recovery went on without it (#243 re-review: it
    /// stopped there, and every start failed the same way). The packages it
    /// meant to remove may still be installed.
    Failed(String),
}

/// At start, before anything reads the LISA domain or the view: for every
/// unfinished journal, make the disk hold `current` again.
/// - `current` is `to` (the switch happened): align the paths to it; the
///   activation is reported, for its audit record, and the journal stays
///   until the caller has written that record and calls [`acknowledge`].
/// - Otherwise: align the paths to `current`, undo the package step from
///   its report (a failed undo is reported, and the rest goes on), point
///   the link back at `current`'s view, and discard `to`.
///
/// The journal goes last; a failure leaves it for the next attempt.
///
/// # Errors
/// The store, a journal, the view or the LISA domain cannot be read or
/// written.
pub fn recover(
    store: &GenerationStore,
    layout: &ApplyLayout,
    packages: &dyn PackageStep,
) -> Result<Vec<Recovered>, ApplyError> {
    let lock = store.lock()?;
    let mut done = Vec::new();
    for (path, journal) in journal::pending(&layout.changes).map_err(io_at(&layout.changes))? {
        let current = store
            .pointers()?
            .current
            .ok_or_else(|| StoreError::Invalid("no current generation".into()))?;
        let manifest = store.manifest(current)?;
        let mut targets = Vec::new();
        for p in &journal.paths {
            let want = lisa_content(store, &layout.view, &manifest, p)?;
            targets.push((p.clone(), want));
        }
        lisa::align(&layout.lisa_home, layout.groups, &targets)?;
        let outcome = if current == journal.to {
            Recovery::Activated
        } else {
            // A package undo that fails is reported, not a reason to stop:
            // the link and N+1 still go back (#243 re-review).
            let packages_back = match &journal.packages {
                Some(run) => match packages.undo(&journal.change, journal.to, run) {
                    Ok(left) if left.is_empty() => PackagesBack::Undone,
                    Ok(left) => PackagesBack::Unknown(left),
                    Err(why) => PackagesBack::Failed(why),
                },
                None if journal.phase >= Phase::Packages
                    && !journal.packages_planned.is_empty() =>
                {
                    PackagesBack::Unknown(journal.packages_planned.clone())
                }
                None => PackagesBack::NotRun,
            };
            let relinked = linked_generation(&layout.view)?.is_some_and(|(g, _)| g == journal.to);
            if relinked {
                crate::view::switch_to(store, &lock, &layout.view, current)?;
            }
            let discarded = discard_unused(store, &lock, &journal, current)?;
            // Its views go whether this attempt or an earlier one that
            // failed after it discarded `to`: otherwise a retry would leave
            // them for good.
            if journal.to > current {
                crate::view::remove_views_of(&layout.view, journal.to)?;
            }
            Recovery::RolledBack {
                discarded,
                relinked,
                packages: packages_back,
            }
        };
        // What the caller must record keeps its journal until it has, and
        // calls [`acknowledge`] (#243 re-review): an activation (its
        // `generation.activated`), and a rollback whose packages may still be
        // installed (its undo failed, or left some for the operator). A crash
        // before the record reports it again, and an undo that failed only
        // for now (the executor not up yet) is tried again.
        let recovered = Recovered {
            journal,
            current,
            outcome,
        };
        if !recovered.awaits_acknowledge() {
            journal::remove(&path).map_err(io_at(&path))?;
        }
        done.push(recovered);
    }
    Ok(done)
}

fn discard_unused(
    store: &GenerationStore,
    lock: &StoreLock,
    journal: &Journal,
    current: GenerationId,
) -> Result<bool, ApplyError> {
    if journal.to <= current || store.meta(journal.to).is_err() {
        return Ok(false);
    }
    store.discard(lock, journal.to)?;
    Ok(true)
}

/// The LISA-domain paths of `generation` whose content on disk differs
/// from it (§4.8: checked at start with both domains; the drift scan,
/// T08-13, acts on them).
///
/// # Errors
/// The store or the LISA domain cannot be read, or something other than a
/// file sits on a tracked path.
pub fn lisa_mismatches(
    store: &GenerationStore,
    layout: &ApplyLayout,
    generation: GenerationId,
) -> Result<Vec<String>, ApplyError> {
    let manifest = store.manifest(generation)?;
    // The generation's files, and the kept root files it may not have.
    let paths: BTreeSet<&str> = manifest
        .entries
        .iter()
        .filter(|e| e.domain == Domain::Lisa)
        .map(|e| e.path.as_str())
        .chain(
            andromeda_lisa::prepare::PLACEHOLDERS
                .iter()
                .map(|(p, _)| *p),
        )
        .collect();
    let mut out = Vec::new();
    for path in paths {
        let want = lisa_content(store, &layout.view, &manifest, path)?;
        let want = want.as_ref().map(|(_, b)| b.as_slice());
        if !lisa::strict_holds(&layout.lisa_home, path, want)? {
            out.push(path.to_owned());
        }
    }
    Ok(out)
}
