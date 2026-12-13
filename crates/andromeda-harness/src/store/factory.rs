//! Listings of factory layers, kept by digest (T08-14): when a new image
//! brings a new factory layer, comparing the old listing with the new one
//! tells which overlay paths the new layer also changed.

use std::fs;
use std::io;

use super::fsutil::{ensure_dir, write_atomic};
use super::{Digest, GenerationStore, StoreError, StoreLock, TreeIndex};

const FACTORY: &str = "factory";

impl GenerationStore {
    /// Keep the listing of a factory layer under its digest, once; returns
    /// the digest.
    ///
    /// # Errors
    /// It could not be written.
    pub fn save_factory_index(
        &self,
        _lock: &StoreLock,
        index: &TreeIndex,
    ) -> Result<Digest, StoreError> {
        let digest = index.digest();
        let dir = self.root().join(FACTORY);
        ensure_dir(&dir, 0o700).map_err(StoreError::io(&dir))?;
        let path = dir.join(format!("{digest}.json"));
        if fs::symlink_metadata(&path).is_err() {
            let text =
                serde_json::to_string(index).map_err(|e| StoreError::Invalid(e.to_string()))?;
            write_atomic(&path, text.as_bytes(), 0o600).map_err(StoreError::io(&path))?;
        }
        Ok(digest)
    }

    /// The listing kept for `digest`, if there is one.
    ///
    /// # Errors
    /// It is unreadable, or does not match its digest.
    pub fn factory_index(&self, digest: &Digest) -> Result<Option<TreeIndex>, StoreError> {
        let path = self.root().join(FACTORY).join(format!("{digest}.json"));
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StoreError::io(&path)(err)),
        };
        let index: TreeIndex = serde_json::from_str(&text).map_err(|e| StoreError::Corrupt {
            what: path.display().to_string(),
            message: e.to_string(),
        })?;
        if index.digest() != *digest {
            return Err(StoreError::Corrupt {
                what: path.display().to_string(),
                message: "the listing does not match its digest".into(),
            });
        }
        Ok(Some(index))
    }

    /// Remove the listings no remaining generation was made against.
    pub(crate) fn prune_factory_indexes(&self) -> Result<(), StoreError> {
        let dir = self.root().join(FACTORY);
        let entries = match fs::read_dir(&dir) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other.map_err(StoreError::io(&dir))?,
        };
        let mut used = std::collections::BTreeSet::new();
        for generation in self.list()? {
            used.insert(self.manifest(generation)?.factory_digest.to_string());
        }
        for entry in entries {
            let entry = entry.map_err(StoreError::io(&dir))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(digest) = name.strip_suffix(".json") else {
                continue;
            };
            if Digest::parse(digest).is_ok() && !used.contains(digest) {
                fs::remove_file(entry.path()).map_err(StoreError::io(&entry.path()))?;
            }
        }
        Ok(())
    }
}
