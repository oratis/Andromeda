//! One side of a change: the files in effect for a generation, or for the
//! base generation with a proposal's operations applied. The tree is the
//! one `materialize` builds (T08-4) from the overlay apply writes (T08-8),
//! so a check sees what will run, not what the operations name.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::change::{ChangeError, Operation};
use crate::store::{Digest, Domain, Entry, EntryOp, GenerationStore, Manifest};
use crate::view::Layout;

/// Where a file's content is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    Factory(PathBuf),
    Object(Digest),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct File {
    source: Source,
    mode: u32,
}

/// Paths with their domain.
pub(crate) type Paths = Vec<(Domain, String)>;

/// The effective files of both domains, by path.
pub(crate) struct Tree<'a> {
    store: &'a GenerationStore,
    andromeda: BTreeMap<String, File>,
    lisa: BTreeMap<String, File>,
}

impl<'a> Tree<'a> {
    /// The tree of a stored generation.
    pub(crate) fn of(
        store: &'a GenerationStore,
        layout: &Layout,
        manifest: &Manifest,
    ) -> Result<Self, ChangeError> {
        Self::build(store, layout, &manifest.entries)
    }

    /// The tree after `operations` on `base`: apply's next overlay (T08-8),
    /// materialized.
    pub(crate) fn after(
        store: &'a GenerationStore,
        layout: &Layout,
        base: &Manifest,
        operations: &[Operation],
    ) -> Result<Self, ChangeError> {
        Self::build(store, layout, &next_entries(layout, base, operations))
    }

    fn build(
        store: &'a GenerationStore,
        layout: &Layout,
        entries: &[Entry],
    ) -> Result<Self, ChangeError> {
        let mut andromeda = BTreeMap::new();
        list_factory(&layout.factory_harness, Path::new(""), &mut andromeda)?;
        let mut lisa = BTreeMap::new();
        for entry in entries {
            let files = match entry.domain {
                Domain::Andromeda => &mut andromeda,
                Domain::Lisa => &mut lisa,
            };
            // As `materialize`: the path and everything below it go.
            remove_below(files, &entry.path);
            files.remove(&entry.path);
            if let EntryOp::Put { sha256, mode, .. } = &entry.op {
                // A file in the way of the directories above gives way.
                let mut at = 0;
                while let Some(i) = entry.path[at..].find('/') {
                    files.remove(&entry.path[..at + i]);
                    at += i + 1;
                }
                files.insert(
                    entry.path.clone(),
                    File {
                        source: Source::Object(sha256.clone()),
                        mode: *mode,
                    },
                );
            }
        }
        Ok(Self {
            store,
            andromeda,
            lisa,
        })
    }

    fn files(&self, domain: Domain) -> &BTreeMap<String, File> {
        match domain {
            Domain::Andromeda => &self.andromeda,
            Domain::Lisa => &self.lisa,
        }
    }

    /// Every path of `domain` that starts with `prefix`, in order.
    pub(crate) fn under<'s>(
        &'s self,
        domain: Domain,
        prefix: &'s str,
    ) -> impl Iterator<Item = &'s str> + 's {
        self.files(domain)
            .range::<str, _>((
                std::ops::Bound::Included(prefix),
                std::ops::Bound::Unbounded,
            ))
            .map(|(path, _)| path.as_str())
            .take_while(move |path| path.starts_with(prefix))
    }

    /// What differs from `old`: the paths that are new here or whose
    /// content or mode differs, and the paths `old` has that are gone.
    pub(crate) fn changes(&self, old: &Self) -> (Paths, Paths) {
        let mut changed = Vec::new();
        let mut removed = Vec::new();
        for domain in [Domain::Andromeda, Domain::Lisa] {
            let (now, before) = (self.files(domain), old.files(domain));
            for (path, file) in now {
                if before.get(path) != Some(file) {
                    changed.push((domain, path.clone()));
                }
            }
            for path in before.keys() {
                if !now.contains_key(path) {
                    removed.push((domain, path.clone()));
                }
            }
        }
        (changed, removed)
    }

    pub(crate) fn contains(&self, domain: Domain, path: &str) -> bool {
        self.files(domain).contains_key(path)
    }

    pub(crate) fn mode(&self, domain: Domain, path: &str) -> Option<u32> {
        self.files(domain).get(path).map(|f| f.mode)
    }

    /// The content at `path`, if there is a file.
    ///
    /// # Errors
    /// An object is missing or corrupt, or a factory file cannot be read.
    pub(crate) fn read(&self, domain: Domain, path: &str) -> Result<Option<Vec<u8>>, ChangeError> {
        match self.files(domain).get(path).map(|f| &f.source) {
            None => Ok(None),
            Some(Source::Object(digest)) => Ok(Some(self.store.objects().get(digest)?)),
            Some(Source::Factory(file)) => {
                fs::read(file).map(Some).map_err(|source| ChangeError::Io {
                    path: file.clone(),
                    source,
                })
            }
        }
    }
}

fn remove_below(files: &mut BTreeMap<String, File>, path: &str) {
    let below = format!("{path}/");
    let doomed: Vec<String> = files
        .range::<str, _>((
            std::ops::Bound::Included(below.as_str()),
            std::ops::Bound::Unbounded,
        ))
        .map(|(p, _)| p)
        .take_while(|p| p.starts_with(&below))
        .cloned()
        .collect();
    for p in doomed {
        files.remove(&p);
    }
}

/// The factory layer's regular files with their mode bits. A missing
/// layer is empty; anything but files and directories is refused, as
/// `materialize` refuses it.
fn list_factory(
    root: &Path,
    rel: &Path,
    out: &mut BTreeMap<String, File>,
) -> Result<(), ChangeError> {
    let dir = root.join(rel);
    let io_at = |path: &Path| {
        let path = path.to_owned();
        move |source| ChangeError::Io { path, source }
    };
    let entries = match fs::read_dir(&dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound && rel.as_os_str().is_empty() => {
            return Ok(());
        }
        other => other.map_err(io_at(&dir))?,
    };
    for entry in entries {
        let entry = entry.map_err(io_at(&dir))?;
        let path = rel.join(entry.file_name());
        let meta = fs::symlink_metadata(entry.path()).map_err(io_at(&entry.path()))?;
        if meta.is_dir() {
            list_factory(root, &path, out)?;
        } else if meta.is_file() {
            let Some(text) = path.to_str() else {
                return Err(ChangeError::Invalid(format!(
                    "the factory layer has a path that is not UTF-8: {}",
                    path.display()
                )));
            };
            out.insert(
                text.to_owned(),
                File {
                    source: Source::Factory(entry.path()),
                    mode: meta.permissions().mode() & 0o777,
                },
            );
        } else {
            return Err(ChangeError::Invalid(format!(
                "the factory layer has something other than a file or directory at {}",
                entry.path().display()
            )));
        }
    }
    Ok(())
}

/// Generation N+1's overlay: N's with each operation applied. A delete of
/// an Andromeda-domain path the factory layer has a file at is a whiteout;
/// otherwise it drops the overlay's entry. This is apply's rule (T08-8,
/// `apply::next_entries`); the two must stay the same.
pub(crate) fn next_entries(
    layout: &Layout,
    base: &Manifest,
    operations: &[Operation],
) -> Vec<Entry> {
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
                entries.insert(
                    key,
                    EntryOp::Put {
                        sha256: sha256.clone(),
                        mode: u32::from_str_radix(mode, 8).unwrap_or(0o644),
                        size: *size,
                    },
                );
            }
            Operation::Delete { domain, path } => {
                let factory = *domain == Domain::Andromeda
                    && fs::symlink_metadata(layout.factory_harness.join(path))
                        .is_ok_and(|m| m.is_file());
                if factory {
                    entries.insert(key, EntryOp::Whiteout);
                } else {
                    entries.remove(&key);
                }
            }
        }
    }
    entries
        .into_iter()
        .map(|((domain, path), op)| Entry { domain, path, op })
        .collect()
}
