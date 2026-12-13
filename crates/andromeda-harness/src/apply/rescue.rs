//! What `andromeda rescue` does to the capability store in direct mode
//! (T10 §4.8, F07 §3.8): no daemon and no executor. Each entry point takes
//! the store lock and refuses while an apply's journal is pending
//! (`recovery_pending`); packages stay as they are and nothing is verified:
//! the next start does both. As after any activation, the journal of
//! [`reset_to_factory`] and [`super::rollback_leaving_packages`] stays until
//! the caller records the action and passes `Applied.change` to
//! [`super::acknowledge`]; until then the store takes no other activation.

use std::path::PathBuf;

use andromeda_core::ChangeId;
use chrono::{DateTime, Utc};

use super::{Applied, ApplyError, ApplyLayout, Current, Packages, activate_new};
use crate::store::{Domain, GenerationStore, Manifest, Meta, Source, StoreError};

/// `rescue reset-routes` (F07 §3.1): a new generation whose overlay is the
/// current one without the Andromeda-domain entries at `paths` (puts and
/// whiteouts alike), so each of them has the factory layer's content
/// again. It is recorded as an operator change, as the online mode submits
/// one (T10 §4.8); its change id names no change record, since direct mode
/// has no change service. The review flag of the current generation stays:
/// what remains of its overlay is the same content.
///
/// # Errors
/// `nothing_to_reset` when the overlay has none of `paths`, a pending
/// journal, and the errors of an activation ([`super::apply`]).
pub fn reset_to_factory(
    store: &GenerationStore,
    layout: &ApplyLayout,
    paths: &[&str],
    proposer: &str,
    now: DateTime<Utc>,
) -> Result<Applied, ApplyError> {
    let lock = store.lock()?;
    super::no_journal(layout)?;
    let current = store
        .pointers()?
        .current
        .ok_or_else(|| StoreError::Invalid("no current generation".into()))?;
    let base = store.manifest(current)?;
    let entries: Vec<_> = base
        .entries
        .iter()
        .filter(|e| !(e.domain == Domain::Andromeda && paths.contains(&e.path.as_str())))
        .cloned()
        .collect();
    if entries.len() == base.entries.len() {
        return Err(ApplyError::NothingToReset(current));
    }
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
        proposer: proposer.to_owned(),
        session: None,
        tainted,
        classification: None,
        title: format!("reset to the factory layer: {}", paths.join(", ")),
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
        &change,
        &manifest,
        &meta,
        Packages::Leave,
    )
}

/// `factory-reset --level lisa` (F07 §3.8): the paths in `LISA_HOME`, each
/// relative to it, that the current generation tracks, as the drift scan
/// sees them (§4.9): its LISA-domain files, the placeholders of the kept
/// root files and the factory's system skills. Everything else under
/// `lisa/` may go; the next start aligns these again.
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
    let current = store
        .pointers()?
        .current
        .ok_or_else(|| StoreError::Invalid("no current generation".into()))?;
    let manifest = store.manifest(current)?;
    Ok(
        super::drift::tracked_paths(&manifest, &layout.view.factory_lisa)?
            .into_iter()
            .map(PathBuf::from)
            .collect(),
    )
}
