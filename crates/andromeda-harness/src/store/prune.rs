//! Cleanup (T08 §4.10, T08-15): old generations go, then objects nothing
//! refers to any more.

use std::collections::BTreeSet;
use std::fs;
use std::time::{Duration, SystemTime};

use andromeda_core::GenerationId;
use chrono::{DateTime, Utc};

use super::fsutil::sync_dir;
use super::generation::EntryOp;
use super::{GenerationStore, StoreError, StoreLock};

/// An unreferenced object younger than this stays: a change being
/// proposed or applied may have stored it before its generation exists.
pub const OBJECT_GRACE: Duration = Duration::from_secs(3600);

/// `[generations]` of `harness.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    /// How many of the newest generations are kept.
    pub keep: u32,
    /// Generations older than this many days go.
    pub keep_days: u32,
}

/// What a cleanup removed, for `generation.pruned`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pruned {
    pub generations: Vec<GenerationId>,
    pub objects: usize,
    pub bytes: u64,
}

impl GenerationStore {
    /// Remove every generation beyond the newest `keep` or older than
    /// `keep_days` (§4.10), except `current`, `good` and the pinned ones,
    /// and the leftovers of interrupted writes. Then remove objects no
    /// remaining generation refers to, unless younger than
    /// [`OBJECT_GRACE`]. A generation goes by a rename first, so it
    /// disappears whole.
    ///
    /// # Errors
    /// The store cannot be read, or a removal failed.
    pub fn prune(
        &self,
        _lock: &StoreLock,
        retention: Retention,
        now: DateTime<Utc>,
    ) -> Result<Pruned, StoreError> {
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
            let beyond = u64::try_from(rank).unwrap_or(u64::MAX) >= u64::from(retention.keep);
            if beyond || meta.created_at < oldest {
                self.remove_generation(*generation)?;
                pruned.generations.push(*generation);
            }
        }
        pruned.generations.sort();
        self.remove_leftovers()?;
        let (objects, bytes) = self.collect_objects()?;
        pruned.objects = objects;
        pruned.bytes = bytes;
        Ok(pruned)
    }

    fn remove_generation(&self, generation: GenerationId) -> Result<(), StoreError> {
        let dir = self.root().join(format!("{:06}", generation.get()));
        let gone = self.root().join(format!(".{:06}.pruned", generation.get()));
        fs::rename(&dir, &gone).map_err(StoreError::io(&dir))?;
        sync_dir(self.root()).map_err(StoreError::io(self.root()))?;
        fs::remove_dir_all(&gone).map_err(StoreError::io(&gone))
    }

    /// `.<n>.tmp` and `.<n>.pruned` directories: with the lock held, no
    /// write is in progress, so they are what a crash left.
    fn remove_leftovers(&self) -> Result<(), StoreError> {
        for entry in fs::read_dir(self.root()).map_err(StoreError::io(self.root()))? {
            let entry = entry.map_err(StoreError::io(self.root()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let ext = std::path::Path::new(&name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or_default();
            let leftover = name.starts_with('.')
                && matches!(ext, "tmp" | "pruned")
                && entry.file_type().is_ok_and(|t| t.is_dir());
            if leftover {
                fs::remove_dir_all(entry.path()).map_err(StoreError::io(&entry.path()))?;
            }
        }
        Ok(())
    }

    /// Remove objects no generation refers to and older than the grace.
    fn collect_objects(&self) -> Result<(usize, u64), StoreError> {
        let mut referenced = BTreeSet::new();
        for generation in self.list()? {
            for entry in self.manifest(generation)?.entries {
                if let EntryOp::Put { sha256, .. } = entry.op {
                    referenced.insert(sha256);
                }
            }
        }
        let now = SystemTime::now();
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
