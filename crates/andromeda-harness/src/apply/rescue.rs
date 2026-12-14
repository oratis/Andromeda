//! What `andromeda rescue` does to the capability store in direct mode
//! (T10 §4.8, F07 §3.8): no daemon and no executor.
//!
//! **Who calls.** The caller holds `kernel/.lock` (so `andromedad` is not
//! running) and runs as the kernel account on the calling thread: the
//! supplementary groups set first, with `lisa` among them (aligning and
//! clearing the LISA tree changes groups and removes `lisa`'s files), then
//! the real, effective and saved GID and UID of `andromeda` (#339 review,
//! #187). As root every entry point fails closed: the store refuses a
//! directory its effective UID does not own, and so does the LISA tree.
//! Those checks are the protection against following what `lisa` planted;
//! they are not to be relaxed for rescue.
//!
//! **What each refuses.** Each entry point takes the store lock and
//! refuses while an apply's journal is pending (`recovery_pending`): see
//! [`recover_leaving_packages`]. A rollback over drifted LISA files
//! refuses with `drift_pending`, as online: [`super::scan`], then
//! [`super::adopt`] its `free` and [`super::revert`] its `protected` paths
//! (T08 §4.9), record them (`drift.adopted`, `drift.reverted`) and
//! acknowledge the adoption's journal, and run the rollback again.
//!
//! **What stays for later.** No package step runs: what earlier changes
//! installed stays installed until the next change that runs the package
//! step, or `andromeda-init --apply-apt`; nothing at the next start aligns
//! packages. Nothing verifies the new generation either, now or at the
//! next start (`Started::unverified_update` is for factory updates only,
//! T08 §4.10 open item). As after any activation, the journal of
//! [`rollback_leaving_packages`] and [`reset_routes`] stays until the
//! caller records the action and passes `Applied.change` to
//! [`super::acknowledge`]; until then the store takes no other activation.
//!
//! **Running it again.** Each is idempotent in effect: run again after it
//! completed, a rollback answers `nothing_to_roll_back` and a reset
//! `nothing_to_reset`; the CLI treats both as done (F07 §6).

use std::path::{Path, PathBuf};

use andromeda_core::{ChangeId, GenerationId};
use chrono::{DateTime, Utc};

use super::journal::PackageRun;
use super::{
    Applied, ApplyError, ApplyLayout, Current, PackageFailure, PackageStep, Packages, Recovered,
    Rollback, activate_new,
};
use crate::PackageDiff;
use crate::store::{Domain, GenerationStore, Manifest, Meta, Source, StoreError};

/// Who the generations rescue makes name as proposer: the person at the
/// machine. Fixed, so a rescue generation can never pass for one the
/// system made, which #244's fallback may undo without asking.
const PROPOSER: &str = "operator";

/// The model files `rescue reset-routes` takes back to the factory layer,
/// always together: T08's V5 compiles them as a pair, so resetting one
/// over an overlaid other could leave a generation whose models do not
/// compile (#339 review).
const ROUTES: [&str; 2] = ["models/providers.toml", "models/routes.toml"];

/// `rescue rollback` and `factory-reset --level harness` (a rollback to
/// generation 1): [`super::rollback`] with no package step, proposed by
/// `operator`.
///
/// A current generation whose own objects are missing or do not match (F07
/// §4.1's "cannot be materialized") is rolled back from without reading
/// them: what it cannot say counts as changed, and a LISA path's `before`
/// is what is on disk (T08 §4.10). This is the way back the start's
/// `no_usable_generation` names.
///
/// # Errors
/// As [`super::rollback`], `drift_pending` included (see the module).
pub fn rollback_leaving_packages(
    store: &GenerationStore,
    layout: &ApplyLayout,
    to: GenerationId,
    now: DateTime<Utc>,
) -> Result<Applied, ApplyError> {
    super::history::rollback_with(
        store,
        layout,
        &Rollback {
            to,
            proposer: PROPOSER,
            now,
        },
        Packages::Leave,
        None,
    )
}

/// `rescue reset-routes` (F07 §3.1): a new generation whose overlay is the
/// current one without the Andromeda-domain entries for
/// `models/providers.toml` and `models/routes.toml` (puts and whiteouts
/// alike), so both have the factory layer's content again. It is recorded
/// as an operator change, as the online mode submits one (T10 §4.8); its
/// change id names no change record, since direct mode has no change
/// service, and readers of a generation's source must not expect one. The
/// review flag of the current generation stays: what remains of its
/// overlay is the same content.
///
/// # Errors
/// `nothing_to_reset` when the overlay has neither file, a pending
/// journal, and the errors of an activation ([`super::apply`]).
pub fn reset_routes(
    store: &GenerationStore,
    layout: &ApplyLayout,
    now: DateTime<Utc>,
) -> Result<Applied, ApplyError> {
    let lock = store.lock()?;
    super::no_journal(layout)?;
    let current = current(store)?;
    let base = store.manifest(current)?;
    let reset = |e: &crate::store::Entry| {
        e.domain == Domain::Andromeda && ROUTES.contains(&e.path.as_str())
    };
    let mut gone: Vec<&str> = base
        .entries
        .iter()
        .filter(|e| reset(e))
        .map(|e| e.path.as_str())
        .collect();
    if gone.is_empty() {
        return Err(ApplyError::NothingToReset(current));
    }
    gone.sort_unstable();
    let title = format!("reset to the factory layer: {}", gone.join(", "));
    let entries: Vec<_> = base.entries.iter().filter(|e| !reset(e)).cloned().collect();
    let tainted = store.meta(current)?.tainted;
    let generation = store.next_id()?;
    let change = ChangeId::new();
    let manifest = Manifest {
        generation,
        factory_digest: base.factory_digest.clone(),
        entries,
    };
    let meta = Meta {
        generation,
        parent: Some(current),
        created_at: now,
        source: Source::Change { change },
        proposer: PROPOSER.to_owned(),
        session: None,
        tainted,
        classification: None,
        title,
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
            damaged: false,
        },
        &change,
        &manifest,
        &meta,
        Packages::Leave,
    )
}

/// The paths in `LISA_HOME`, each relative to it, that the current
/// generation tracks, as the drift scan sees them (T08 §4.9): its
/// LISA-domain files, the placeholders of the kept root files and the
/// factory's system skills. For showing what `factory-reset --level lisa`
/// keeps; [`clear_untracked_lisa`] does the clearing.
///
/// # Errors
/// A pending journal, or the store or the factory's system skills cannot
/// be read.
pub fn tracked_lisa_paths(
    store: &GenerationStore,
    layout: &ApplyLayout,
) -> Result<Vec<PathBuf>, ApplyError> {
    let _lock = store.lock()?;
    super::no_journal(layout)?;
    let manifest = store.manifest(current(store)?)?;
    Ok(
        super::drift::tracked_paths(&manifest, &layout.view.factory_lisa)?
            .into_iter()
            .map(PathBuf::from)
            .collect(),
    )
}

/// `factory-reset --level lisa` (F07 §3.8): remove everything under
/// `LISA_HOME` but the paths [`tracked_lisa_paths`] lists, `config.env`
/// and `.home/` (fixed files `andromedad` rewrites before every start of
/// `lisa`), and the directories on the way to them; `skills/` and
/// `plugins/` stay as directories. Memory, SOUL, sessions, tasks and
/// LISA's Warden state go; the next start re-seeds `warden/` and aligns
/// the tracked files to the current generation.
///
/// Everything goes through directory descriptors and never through a link
/// (T08 §4.8's remover): a link is removed itself, not what it points to,
/// and a directory `lisa` closed to the kernel account is moved aside under
/// `.andromeda-removing-aside-*` (the next drift scan reports it). Returns
/// the top of each removed subtree, relative to `LISA_HOME`. Interrupted,
/// it is run again (F07 §3.8: removal is idempotent).
///
/// # Errors
/// A pending journal; the store cannot be read; `lisa_tree_unsafe` for a
/// tree too deep or too wide to clear, or something it cannot remove.
pub fn clear_untracked_lisa(
    store: &GenerationStore,
    layout: &ApplyLayout,
) -> Result<Vec<String>, ApplyError> {
    let _lock = store.lock()?;
    super::no_journal(layout)?;
    let manifest = store.manifest(current(store)?)?;
    let tracked = super::drift::tracked_paths(&manifest, &layout.view.factory_lisa)?;
    Ok(super::lisa::remove_untracked(
        &layout.lisa_home,
        &reset_keeps(tracked),
        &RESET_STRUCTURE,
    )?)
}

/// What `factory-reset --level lisa` keeps whole besides the tracked paths:
/// the fixed files andromedad rewrites before every start of `lisa`.
const RESET_KEEPS: [&str; 2] = ["config.env", ".home"];

/// The directories it keeps as directories.
const RESET_STRUCTURE: [&str; 2] = ["skills", "plugins"];

fn reset_keeps(mut tracked: Vec<String>) -> Vec<String> {
    tracked.extend(RESET_KEEPS.map(str::to_owned));
    tracked
}

/// What [`clear_untracked_lisa`] would remove from `lisa_home`, given the
/// paths the current generation tracks (from [`tracked_lisa_paths`];
/// none when the store cannot be read yet), removing nothing: every entry
/// it would remove, a removed directory and everything in it, each with
/// whether it is a directory, sorted. The same keeps and the same walk as
/// the reset, so `andromeda state import`'s target check agrees with it
/// (#424). Through descriptors, never following a link.
///
/// # Errors
/// `lisa_tree_unsafe` for a tree too deep or too wide to look through
/// (more than 16384 entries), or a link where a directory belongs; I/O.
pub fn untracked_lisa(
    lisa_home: &Path,
    tracked: &[String],
) -> Result<Vec<(String, bool)>, ApplyError> {
    Ok(super::lisa::untracked(
        lisa_home,
        &reset_keeps(tracked.to_vec()),
        &RESET_STRUCTURE,
    )?)
}

/// [`super::recover`] for direct mode, where no executor can undo a
/// package step (#339 review). An interrupted apply is rolled back or
/// forward as online; one whose package step had run reports its packages
/// as `Failed` (they may still be installed) and keeps its journal, the
/// only record of them. The caller records each outcome and, once the
/// operator has seen what may remain, passes the journal's change to
/// [`super::acknowledge`]; the entry points above refuse until then. Never
/// recover with [`super::NoPackages`] here: its undo reports nothing left.
///
/// # Errors
/// As [`super::recover`].
pub fn recover_leaving_packages(
    store: &GenerationStore,
    layout: &ApplyLayout,
) -> Result<Vec<Recovered>, ApplyError> {
    super::recover(store, layout, &NoExecutor)
}

/// The package step of direct mode: there is none.
struct NoExecutor;

const NO_EXECUTOR: &str =
    "rescue runs without the executor: packages are left as they are, and may still be installed";

impl PackageStep for NoExecutor {
    fn run(
        &self,
        _: &ChangeId,
        _: GenerationId,
        _: &PackageDiff,
        _: &mut dyn FnMut(&PackageRun) -> Result<(), String>,
    ) -> Result<PackageRun, PackageFailure> {
        Err(PackageFailure {
            why: NO_EXECUTOR.into(),
            partial: None,
        })
    }

    fn undo(&self, _: &ChangeId, _: GenerationId, _: &PackageRun) -> Result<Vec<String>, String> {
        Err(NO_EXECUTOR.into())
    }
}

fn current(store: &GenerationStore) -> Result<GenerationId, ApplyError> {
    Ok(store
        .pointers()?
        .current
        .ok_or_else(|| StoreError::Invalid("no current generation".into()))?)
}
