//! Cleanup (T08 §4.10, T08-15): old generations go, then objects nothing
//! refers to any more.

use std::collections::BTreeSet;
use std::fs;
use std::time::{Duration, SystemTime};

use andromeda_core::GenerationId;
use chrono::{DateTime, Utc};

use super::fsutil::sync_dir;
use super::generation::{EntryOp, Source};
use super::{Digest, GenerationStore, StoreError, StoreLock};

/// An unreferenced object younger than this stays: a change being
/// proposed or applied may have stored it before its generation exists.
/// Changes that wait longer (for approval, or finished ones kept for
/// seven days, §4.6) are roots of their own: the caller passes their
/// digests to [`GenerationStore::prune`].
pub const OBJECT_GRACE: Duration = Duration::from_secs(3600);

/// `[generations]` of `harness.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    /// How many of the newest generations are kept; at least 1.
    pub keep: u32,
    /// Generations older than this many days go.
    pub keep_days: u32,
}

/// What a cleanup removed, for `generation.pruned`, and what it could not
/// do. A failure never hides what was removed before it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Removed now, or found half-removed by an earlier run and finished.
    pub generations: Vec<GenerationId>,
    pub objects: usize,
    pub bytes: u64,
    /// One line per removal that failed, or why objects were not collected.
    pub failures: Vec<String>,
}

impl GenerationStore {
    /// Remove every generation beyond the newest `keep` or older than
    /// `keep_days` (§4.10), except `current`, `good`, the pinned ones and
    /// the factory generation (F07: `factory-reset --level harness` rolls
    /// back to it), and the leftovers of interrupted writes. Then remove
    /// objects that neither a remaining generation nor `live` (the staged
    /// content of changes not yet expired, T08-7) refers to, unless younger
    /// than [`OBJECT_GRACE`] at `now`. A generation goes by a rename first,
    /// so it disappears whole. Numbers are not reused afterwards (T08-3's
    /// `allocated`).
    ///
    /// Failures after the start are recorded in [`Pruned::failures`] and
    /// the cleanup goes on; a manifest that cannot be read stops the object
    /// collection (nothing can be proven unreferenced) and says so there.
    ///
    /// # Errors
    /// `keep` is 0, or the pointers or the list of generations cannot be
    /// read: nothing is removed then.
    pub fn prune(
        &self,
        _lock: &StoreLock,
        retention: Retention,
        now: DateTime<Utc>,
        live: &BTreeSet<Digest>,
    ) -> Result<Pruned, StoreError> {
        if retention.keep == 0 {
            return Err(StoreError::Invalid(
                "generations.keep must be at least 1".into(),
            ));
        }
        let pointers = self.pointers()?;
        let protected: BTreeSet<GenerationId> = pointers
            .current
            .into_iter()
            .chain(pointers.good)
            .chain(pointers.pinned.iter().copied())
            .collect();
        let oldest = now - chrono::Duration::days(i64::from(retention.keep_days));
        let mut pruned = Pruned::default();
        let generations = self.list()?;
        for (rank, generation) in generations.iter().rev().enumerate() {
            if protected.contains(generation) {
                continue;
            }
            // A generation that cannot be read is left for the operator.
            let Ok(meta) = self.meta(*generation) else {
                continue;
            };
            if matches!(meta.source, Source::Factory {}) {
                continue;
            }
            let beyond = u64::try_from(rank).unwrap_or(u64::MAX) >= u64::from(retention.keep);
            if beyond || meta.created_at < oldest {
                match self.remove_generation(*generation) {
                    Ok(()) => pruned.generations.push(*generation),
                    Err(err) => pruned
                        .failures
                        .push(format!("generation {generation}: {err}")),
                }
            }
        }
        self.remove_leftovers(&mut pruned);
        pruned.generations.sort();
        pruned.generations.dedup();
        if let Err(err) = self.prune_factory_indexes() {
            pruned.failures.push(format!("factory listings: {err}"));
        }
        match self.collect_objects(live, now) {
            Ok((objects, bytes)) => {
                pruned.objects = objects;
                pruned.bytes = bytes;
            }
            Err(err) => pruned
                .failures
                .push(format!("objects not collected: {err}")),
        }
        Ok(pruned)
    }

    /// Remove a generation that was written but never became current: an
    /// apply that stopped before its switch (T08 §4.8 steps 3–6). Refuses
    /// the current, good and pinned generations and any not newer than
    /// `current`.
    ///
    /// # Errors
    /// The generation is protected or the removal failed.
    pub fn discard(&self, _lock: &StoreLock, generation: GenerationId) -> Result<(), StoreError> {
        let pointers = self.pointers()?;
        if pointers.current.is_some_and(|c| generation <= c)
            || pointers.good == Some(generation)
            || pointers.pinned.contains(&generation)
        {
            return Err(StoreError::Invalid(format!(
                "generation {generation} is not an unused new generation"
            )));
        }
        self.remove_generation(generation)
    }

    /// Rename the generation away (it is gone from then on), then remove
    /// it. A removal that fails here is retried and reported by
    /// [`Self::remove_leftovers`] in the same cleanup.
    fn remove_generation(&self, generation: GenerationId) -> Result<(), StoreError> {
        let dir = self.root().join(format!("{:06}", generation.get()));
        let gone = self.root().join(format!(".{:06}.pruned", generation.get()));
        fs::rename(&dir, &gone).map_err(StoreError::io(&dir))?;
        sync_dir(self.root()).map_err(StoreError::io(self.root()))?;
        let _ = fs::remove_dir_all(&gone);
        Ok(())
    }

    /// `.<n>.tmp` and `.<n>.pruned` directories: with the lock held, no
    /// write is in progress, so they are what a crash left. A `.pruned` one
    /// was a generation on its way out: it is reported as pruned (its audit
    /// record may not have been written), and as a failure if it is still
    /// there after this attempt.
    fn remove_leftovers(&self, pruned: &mut Pruned) {
        let entries = match fs::read_dir(self.root()) {
            Ok(entries) => entries,
            Err(err) => {
                pruned
                    .failures
                    .push(format!("{}: {err}", self.root().display()));
                return;
            }
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let ext = std::path::Path::new(&name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or_default();
            let leftover = name.starts_with('.')
                && matches!(ext, "tmp" | "pruned")
                && entry.file_type().is_ok_and(|t| t.is_dir());
            if !leftover {
                continue;
            }
            if ext == "pruned"
                && let Some(generation) = name
                    .trim_start_matches('.')
                    .trim_end_matches(".pruned")
                    .parse::<u64>()
                    .ok()
                    .and_then(|n| GenerationId::new(n).ok())
                && matches!(self.meta(generation), Err(StoreError::NotFound(_)))
            {
                pruned.generations.push(generation);
            }
            if let Err(err) = fs::remove_dir_all(entry.path()) {
                pruned
                    .failures
                    .push(format!("{}: {err}", entry.path().display()));
            }
        }
    }

    /// Remove objects no generation and no live change refers to and older
    /// than the grace at `now`.
    fn collect_objects(
        &self,
        live: &BTreeSet<Digest>,
        now: DateTime<Utc>,
    ) -> Result<(usize, u64), StoreError> {
        let mut referenced = live.clone();
        for generation in self.list()? {
            for entry in self.manifest(generation)?.entries {
                if let EntryOp::Put { sha256, .. } = entry.op {
                    referenced.insert(sha256);
                }
            }
        }
        let now = SystemTime::from(now);
        let (mut count, mut bytes) = (0, 0);
        for digest in self.objects().list()? {
            if referenced.contains(&digest) {
                continue;
            }
            let path = self.objects().path(&digest);
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            let young = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .is_none_or(|age| age < OBJECT_GRACE);
            if young {
                continue;
            }
            self.objects().remove(&digest)?;
            count += 1;
            bytes += meta.len();
        }
        Ok((count, bytes))
    }
}
