//! The generation store itself: generation directories and pointers.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use andromeda_core::GenerationId;
use chrono::{DateTime, Utc};

use super::fsutil::{ensure_dir, sync_dir, write_atomic};
use super::generation::{EntryOp, Manifest, Meta, Source};
use super::{Digest, ObjectStore};

const CURRENT: &str = "current";
const GOOD: &str = "good";
const PINNED: &str = "pinned.json";
/// The highest generation number ever given out.
const ALLOCATED: &str = "allocated";
const LOCK: &str = ".lock";
const OBJECTS: &str = "objects";
const MANIFEST: &str = "manifest.json";
const META: &str = "meta.json";
/// Pointer and generation files: the store is the kernel's alone.
const FILE_MODE: u32 = 0o600;

/// What went wrong with the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// Something on disk is not what the store wrote: the generation (or
    /// pointer) cannot be used (T08 §4.12).
    #[error("{what} is corrupt: {message}")]
    Corrupt { what: String, message: String },
    #[error("generation {0} does not exist")]
    NotFound(GenerationId),
    #[error("generation {0} already exists")]
    Exists(GenerationId),
    /// A caller asked for something the store's rules refuse.
    #[error("{0}")]
    Invalid(String),
}

impl StoreError {
    pub(crate) fn io(path: &Path) -> impl FnOnce(io::Error) -> Self + '_ {
        move |source| Self::Io {
            path: path.to_owned(),
            source,
        }
    }

    fn corrupt(what: impl Into<String>, message: &impl ToString) -> Self {
        Self::Corrupt {
            what: what.into(),
            message: message.to_string(),
        }
    }
}

/// The three pointers (T08 §4.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pointers {
    pub current: Option<GenerationId>,
    pub good: Option<GenerationId>,
    pub pinned: BTreeSet<GenerationId>,
}

/// The store's exclusive lock (`generations/.lock`): held for anything that
/// writes a generation or a pointer. Released on drop.
#[derive(Debug)]
pub struct StoreLock {
    _file: File,
}

/// `$ANDROMEDA_HOME/generations`.
#[derive(Debug, Clone)]
pub struct GenerationStore {
    root: PathBuf,
    objects: ObjectStore,
}

impl GenerationStore {
    /// Open the store at `root`, making it (0700) and `objects/` if absent.
    ///
    /// # Errors
    /// It cannot be made, or an existing directory is not the caller's or
    /// is open to others.
    pub fn open(root: &Path) -> Result<Self, StoreError> {
        ensure_dir(root, 0o700).map_err(StoreError::io(root))?;
        let meta = fs::symlink_metadata(root).map_err(StoreError::io(root))?;
        let uid = rustix::process::geteuid().as_raw();
        if !meta.is_dir() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 {
            return Err(StoreError::Invalid(format!(
                "{} is not a private directory of uid {uid}",
                root.display()
            )));
        }
        let objects = root.join(OBJECTS);
        ensure_dir(&objects, 0o700).map_err(StoreError::io(&objects))?;
        Ok(Self {
            root: root.to_owned(),
            objects: ObjectStore::new(objects),
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn objects(&self) -> &ObjectStore {
        &self.objects
    }

    /// Take the exclusive lock, waiting for another holder.
    ///
    /// # Errors
    /// The lock file cannot be opened or locked.
    pub fn lock(&self) -> Result<StoreLock, StoreError> {
        let path = self.root.join(LOCK);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(FILE_MODE)
            .open(&path)
            .map_err(StoreError::io(&path))?;
        fs4::FileExt::lock(&file).map_err(StoreError::io(&path))?;
        Ok(StoreLock { _file: file })
    }

    /// The pointers as they are now.
    ///
    /// # Errors
    /// A pointer is unreadable or malformed.
    pub fn pointers(&self) -> Result<Pointers, StoreError> {
        let pinned = match self.read_optional(PINNED)? {
            None => BTreeSet::new(),
            Some(text) => {
                serde_json::from_str(&text).map_err(|e| StoreError::corrupt(PINNED, &e))?
            }
        };
        Ok(Pointers {
            current: self.read_number(CURRENT)?,
            good: self.read_number(GOOD)?,
            pinned,
        })
    }

    /// Point `current` at `generation`, which must exist and be intact.
    ///
    /// # Errors
    /// It does not, or the pointer cannot be written.
    pub fn set_current(
        &self,
        _lock: &StoreLock,
        generation: GenerationId,
    ) -> Result<(), StoreError> {
        self.check(generation)?;
        self.write_pointer(CURRENT, &format!("{generation}\n"))
    }

    /// Point `good` at `generation`, which must exist.
    ///
    /// # Errors
    /// It does not, or the pointer cannot be written.
    pub fn set_good(&self, _lock: &StoreLock, generation: GenerationId) -> Result<(), StoreError> {
        self.meta(generation)?;
        self.write_pointer(GOOD, &format!("{generation}\n"))
    }

    /// Replace the pinned set; every member must exist.
    ///
    /// # Errors
    /// One does not, or the file cannot be written.
    pub fn set_pinned(
        &self,
        _lock: &StoreLock,
        pinned: &BTreeSet<GenerationId>,
    ) -> Result<(), StoreError> {
        for generation in pinned {
            self.meta(*generation)?;
        }
        let text = serde_json::to_string(pinned).map_err(|e| StoreError::Invalid(e.to_string()))?;
        self.write_pointer(PINNED, &format!("{text}\n"))
    }

    /// The next generation number: one above every number given out
    /// (`allocated`, written before each generation appears) and every
    /// generation directory there is. A number is never reused, also after
    /// the highest generation is discarded or pruned (§4.10).
    ///
    /// # Errors
    /// The store cannot be listed or `allocated` is malformed.
    pub fn next_id(&self) -> Result<GenerationId, StoreError> {
        let listed = self
            .directories()?
            .into_iter()
            .map(GenerationId::get)
            .max()
            .unwrap_or(0);
        let allocated = self.read_number(ALLOCATED)?.map_or(0, GenerationId::get);
        GenerationId::new(listed.max(allocated) + 1).map_err(|e| StoreError::Invalid(e.to_string()))
    }

    /// Write a new generation. Its objects must already be in the library
    /// with the sizes the manifest gives; its parent, if any, must exist.
    /// The directory appears complete or not at all: it is written under a
    /// temporary name and renamed into place.
    ///
    /// # Errors
    /// A rule is broken, the generation exists, or a write failed.
    pub fn write(
        &self,
        _lock: &StoreLock,
        manifest: &Manifest,
        meta: &Meta,
    ) -> Result<(), StoreError> {
        let generation = manifest.generation;
        if meta.generation != generation {
            return Err(StoreError::Invalid(format!(
                "meta.json names generation {}, the manifest {generation}",
                meta.generation
            )));
        }
        manifest.check().map_err(StoreError::Invalid)?;
        check_meta(meta)?;
        if let Some(parent) = meta.parent {
            if parent >= generation {
                return Err(StoreError::Invalid(format!(
                    "parent {parent} is not older than {generation}"
                )));
            }
            self.meta(parent)?;
        }
        self.check_objects(manifest)?;
        let dir = self.generation_dir(generation);
        if fs::symlink_metadata(&dir).is_ok() {
            return Err(StoreError::Exists(generation));
        }
        let next = self.next_id()?;
        if generation != next {
            return Err(StoreError::Invalid(format!(
                "generation {generation} is not the next number, {next}"
            )));
        }
        let tmp = self.root.join(format!(".{}.tmp", dir_name(generation)));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir(&tmp).map_err(StoreError::io(&tmp))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700))
            .map_err(StoreError::io(&tmp))?;
        write_atomic(
            &tmp.join(MANIFEST),
            to_json(manifest)?.as_bytes(),
            FILE_MODE,
        )
        .map_err(StoreError::io(&tmp))?;
        write_atomic(&tmp.join(META), to_json(meta)?.as_bytes(), FILE_MODE)
            .map_err(StoreError::io(&tmp))?;
        // Given out before it appears: a crash in between skips a number,
        // never reuses one.
        self.write_pointer(ALLOCATED, &format!("{generation}\n"))?;
        fs::rename(&tmp, &dir).map_err(StoreError::io(&dir))?;
        sync_dir(&self.root).map_err(StoreError::io(&self.root))
    }

    /// Replace `meta.json` of an existing generation; only `verify`,
    /// `tainted` and `marked_good_at` may differ from what is there.
    ///
    /// # Errors
    /// The generation does not exist, another field changed, or the write
    /// failed.
    pub fn update_meta(&self, _lock: &StoreLock, meta: &Meta) -> Result<(), StoreError> {
        let old = self.meta(meta.generation)?;
        let mutable = |m: &Meta| {
            let mut m = m.clone();
            m.verify = None;
            m.tainted = false;
            m.marked_good_at = None;
            m
        };
        if mutable(&old) != mutable(meta) {
            return Err(StoreError::Invalid(format!(
                "generation {}: only verify, tainted and marked_good_at may change",
                meta.generation
            )));
        }
        let path = self.generation_dir(meta.generation).join(META);
        let text = to_json(meta)?;
        write_atomic(&path, text.as_bytes(), FILE_MODE).map_err(StoreError::io(&path))
    }

    /// The manifest of `generation`.
    ///
    /// # Errors
    /// Missing, unreadable, malformed, or naming another generation.
    pub fn manifest(&self, generation: GenerationId) -> Result<Manifest, StoreError> {
        let manifest: Manifest = self.read_json(generation, MANIFEST)?;
        if manifest.generation != generation {
            return Err(StoreError::corrupt(
                format!("generation {generation}"),
                &format!("manifest.json names generation {}", manifest.generation),
            ));
        }
        manifest
            .check()
            .map_err(|e| StoreError::corrupt(format!("generation {generation}"), &e))?;
        Ok(manifest)
    }

    /// The metadata of `generation`.
    ///
    /// # Errors
    /// Missing, unreadable, malformed, or naming another generation.
    pub fn meta(&self, generation: GenerationId) -> Result<Meta, StoreError> {
        let meta: Meta = self.read_json(generation, META)?;
        if meta.generation != generation {
            return Err(StoreError::corrupt(
                format!("generation {generation}"),
                &format!("meta.json names generation {}", meta.generation),
            ));
        }
        Ok(meta)
    }

    /// Every complete generation, oldest first.
    ///
    /// # Errors
    /// The store cannot be listed.
    pub fn list(&self) -> Result<Vec<GenerationId>, StoreError> {
        Ok(self
            .directories()?
            .into_iter()
            .filter(|g| {
                let dir = self.generation_dir(*g);
                dir.join(MANIFEST).is_file() && dir.join(META).is_file()
            })
            .collect())
    }

    /// `generation` exists and every object its manifest puts is in the
    /// library and intact: it can be materialized (§4.12).
    ///
    /// # Errors
    /// `Corrupt`: an object is not there or does not match. `Io`: one could
    /// not be read, which says nothing about the generation (ADR 0007).
    pub fn check(&self, generation: GenerationId) -> Result<(), StoreError> {
        self.meta(generation)?;
        let manifest = self.manifest(generation)?;
        self.check_objects(&manifest)
    }

    /// First start (T08 §4.4, §4.10): when there is no `current`, write
    /// generation 1, the factory layer alone (an empty overlay against
    /// `factory_digest`), and make it `current` and `good`. Returns the
    /// current generation either way.
    ///
    /// # Errors
    /// The store cannot be read or written.
    pub fn init_factory(
        &self,
        lock: &StoreLock,
        factory_digest: &Digest,
        now: DateTime<Utc>,
    ) -> Result<GenerationId, StoreError> {
        let pointers = self.pointers()?;
        if let Some(current) = pointers.current {
            // Written by an older order (current, then good) that stopped
            // in between: give the fallback its target.
            if pointers.good.is_none() && matches!(self.meta(current)?.source, Source::Factory {}) {
                self.set_good(lock, current)?;
            }
            return Ok(current);
        }
        // No `current`: either a new store, or a start that stopped after
        // writing generation 1. Anything else is not a store this code
        // made, and is left for the operator.
        match self.directories()?.as_slice() {
            [] => {}
            [only] if matches!(self.meta(*only)?.source, Source::Factory {}) => {
                self.check(*only)?;
                self.set_good(lock, *only)?;
                self.set_current(lock, *only)?;
                return Ok(*only);
            }
            _ => {
                return Err(StoreError::corrupt(
                    "generations",
                    &"generations exist but none is current",
                ));
            }
        }
        let generation = self.next_id()?;
        let manifest = Manifest {
            generation,
            factory_digest: factory_digest.clone(),
            entries: Vec::new(),
        };
        let meta = Meta {
            generation,
            parent: None,
            created_at: now,
            source: Source::Factory {},
            proposer: "system".into(),
            session: None,
            tainted: false,
            classification: None,
            title: "factory layer".into(),
            verify: None,
            factory_conflicts: Vec::new(),
            // The factory layer is the image's own: the boot fallback
            // (§4.10) always has somewhere to go.
            marked_good_at: Some(now),
        };
        self.write(lock, &manifest, &meta)?;
        // `good` first: once `current` is there, a start returns early.
        self.set_good(lock, generation)?;
        self.set_current(lock, generation)?;
        Ok(generation)
    }

    /// An object that is not there is damage. One that could not be read (an
    /// I/O error, too many open files) is not known to be: the error is
    /// returned as it is, so that nobody drops an overlay for it.
    fn check_objects(&self, manifest: &Manifest) -> Result<(), StoreError> {
        for entry in &manifest.entries {
            if let EntryOp::Put { sha256, size, .. } = &entry.op {
                let bytes = self.objects.get(sha256).map_err(|e| match e {
                    StoreError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound => {
                        StoreError::corrupt(
                            format!("generation {}", manifest.generation),
                            &format!("object {sha256} for {} is missing", entry.path),
                        )
                    }
                    other => other,
                })?;
                if bytes.len() as u64 != *size {
                    return Err(StoreError::corrupt(
                        format!("generation {}", manifest.generation),
                        &format!("{}: size {} is not {size}", entry.path, bytes.len()),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Every generation directory name there is, complete or not.
    fn directories(&self) -> Result<Vec<GenerationId>, StoreError> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(StoreError::io(&self.root))? {
            let entry = entry.map_err(StoreError::io(&self.root))?;
            if let Some(generation) = entry.file_name().to_str().and_then(parse_dir_name) {
                out.push(generation);
            }
        }
        out.sort();
        Ok(out)
    }

    fn generation_dir(&self, generation: GenerationId) -> PathBuf {
        self.root.join(dir_name(generation))
    }

    fn read_json<T: serde::de::DeserializeOwned>(
        &self,
        generation: GenerationId,
        file: &str,
    ) -> Result<T, StoreError> {
        let dir = self.generation_dir(generation);
        if fs::symlink_metadata(&dir).is_err() {
            return Err(StoreError::NotFound(generation));
        }
        let path = dir.join(file);
        let text = fs::read_to_string(&path).map_err(StoreError::io(&path))?;
        serde_json::from_str(&text).map_err(|e| StoreError::corrupt(path.display().to_string(), &e))
    }

    fn read_optional(&self, name: &str) -> Result<Option<String>, StoreError> {
        let path = self.root.join(name);
        match fs::read_to_string(&path) {
            Ok(text) => Ok(Some(text)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(StoreError::io(&path)(err)),
        }
    }

    fn read_number(&self, name: &str) -> Result<Option<GenerationId>, StoreError> {
        let Some(text) = self.read_optional(name)? else {
            return Ok(None);
        };
        let number = text
            .strip_suffix('\n')
            .unwrap_or(&text)
            .parse::<GenerationId>()
            .map_err(|e| StoreError::corrupt(name, &e))?;
        Ok(Some(number))
    }

    fn write_pointer(&self, name: &str, text: &str) -> Result<(), StoreError> {
        let path = self.root.join(name);
        write_atomic(&path, text.as_bytes(), FILE_MODE).map_err(StoreError::io(&path))
    }
}

/// The checks `meta.json` must pass to be written.
fn check_meta(meta: &Meta) -> Result<(), StoreError> {
    if !matches!(
        meta.proposer.as_str(),
        "harness" | "operator" | "host" | "system"
    ) {
        return Err(StoreError::Invalid(format!(
            "unknown proposer {:?}",
            meta.proposer
        )));
    }
    match meta.source {
        Source::Factory {} if meta.parent.is_some() => Err(StoreError::Invalid(
            "the factory generation has no parent".into(),
        )),
        Source::Factory {} => Ok(()),
        _ if meta.parent.is_none() => Err(StoreError::Invalid(format!(
            "generation {} has no parent",
            meta.generation
        ))),
        _ => Ok(()),
    }
}

/// `000017`: six digits at least, so names sort by number while they last.
fn dir_name(generation: GenerationId) -> String {
    format!("{:06}", generation.get())
}

fn parse_dir_name(name: &str) -> Option<GenerationId> {
    if name.len() < 6 || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number: u64 = name.parse().ok()?;
    (dir_name(GenerationId::new(number).ok()?) == name)
        .then(|| GenerationId::new(number).ok())
        .flatten()
}

/// Pretty JSON with a final newline.
fn to_json<T: serde::Serialize>(value: &T) -> Result<String, StoreError> {
    let mut text =
        serde_json::to_string_pretty(value).map_err(|e| StoreError::Invalid(e.to_string()))?;
    text.push('\n');
    Ok(text)
}
