//! The content-addressed object library: `objects/ab/cdef…`, named by the
//! SHA-256 of the content, shared by every generation.

use std::fs;
use std::io;
use std::path::PathBuf;

use super::fsutil::{ensure_dir, write_atomic};
use super::{Digest, StoreError};

/// Objects are read-only once written.
const OBJECT_MODE: u32 = 0o400;

#[derive(Debug, Clone)]
pub struct ObjectStore {
    dir: PathBuf,
}

impl ObjectStore {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Where the object `digest` lives.
    #[must_use]
    pub fn path(&self, digest: &Digest) -> PathBuf {
        let (fan, rest) = digest.as_str().split_at(2);
        self.dir.join(fan).join(rest)
    }

    /// Store `bytes`, once: content already there and intact is kept (its
    /// modification time renewed). A file at the name whose content does
    /// not match is replaced.
    ///
    /// # Errors
    /// The object could not be written.
    pub fn put(&self, bytes: &[u8]) -> Result<Digest, StoreError> {
        let digest = Digest::of(bytes);
        let path = self.path(&digest);
        if self.get(&digest).is_ok() {
            // Stored again: it is new to whoever stores it, so cleanup's
            // grace (T08-15) starts over.
            fs::File::open(&path)
                .and_then(|f| f.set_modified(std::time::SystemTime::now()))
                .map_err(StoreError::io(&path))?;
            return Ok(digest);
        }
        let fan = path.parent().unwrap_or(&self.dir);
        ensure_dir(fan, 0o700).map_err(StoreError::io(fan))?;
        write_atomic(&path, bytes, OBJECT_MODE).map_err(StoreError::io(&path))?;
        Ok(digest)
    }

    /// The content of `digest`, checked against it.
    ///
    /// # Errors
    /// Missing (`Io`), or the content does not match (`Corrupt`).
    pub fn get(&self, digest: &Digest) -> Result<Vec<u8>, StoreError> {
        let path = self.path(digest);
        let bytes = fs::read(&path).map_err(StoreError::io(&path))?;
        if Digest::of(&bytes) != *digest {
            return Err(StoreError::Corrupt {
                what: format!("object {digest}"),
                message: "the content does not match its digest".into(),
            });
        }
        Ok(bytes)
    }

    /// Every object name in the library, for reference scans.
    ///
    /// # Errors
    /// The library cannot be listed.
    pub fn list(&self) -> Result<Vec<Digest>, StoreError> {
        let mut out = Vec::new();
        let fans = match fs::read_dir(&self.dir) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(out),
            other => other.map_err(StoreError::io(&self.dir))?,
        };
        for fan in fans {
            let fan = fan.map_err(StoreError::io(&self.dir))?;
            let fan_name = fan.file_name().to_string_lossy().into_owned();
            if fan_name.len() != 2 || !fan.path().is_dir() {
                continue;
            }
            for object in fs::read_dir(fan.path()).map_err(StoreError::io(&fan.path()))? {
                let object = object.map_err(StoreError::io(&fan.path()))?;
                let name = format!("{fan_name}{}", object.file_name().to_string_lossy());
                if let Ok(digest) = Digest::parse(&name) {
                    out.push(digest);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// Delete one object (reference scans only, T08-15).
    ///
    /// # Errors
    /// It could not be removed; an object already gone is not an error.
    pub fn remove(&self, digest: &Digest) -> Result<(), StoreError> {
        let path = self.path(digest);
        match fs::remove_file(&path) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(StoreError::io(&path)(err)),
            _ => Ok(()),
        }
    }
}
