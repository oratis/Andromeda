//! `harness.d/<N>/` and the `harness` link.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use andromeda_core::{GenerationId, Paths};
use chrono::{DateTime, Utc};

use crate::store::{Domain, EntryOp, GenerationStore, StoreError, StoreLock, tree_digest};

/// Where the layers and the view live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The Andromeda domain's factory layer (`defaults/harness`).
    pub factory_harness: PathBuf,
    /// The LISA domain's factory layer (`defaults/lisa-plugin`).
    pub factory_lisa: PathBuf,
    /// `harness.d/`: materialized generations.
    pub views: PathBuf,
    /// The `harness` symlink.
    pub link: PathBuf,
}

impl Layout {
    #[must_use]
    pub fn of(paths: &Paths) -> Self {
        Self {
            factory_harness: paths.defaults_harness(),
            factory_lisa: paths.defaults_lisa_plugin(),
            views: paths.harness_views_dir(),
            link: paths.harness_view(),
        }
    }
}

/// What went wrong materializing or switching.
#[derive(Debug, thiserror::Error)]
pub enum ViewError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{0}")]
    Invalid(String),
}

fn io_at(path: &Path) -> impl FnOnce(io::Error) -> ViewError + '_ {
    move |source| ViewError::Io {
        path: path.to_owned(),
        source,
    }
}

/// The name a legacy `harness` directory is moved to on the first switch.
const LEGACY: &str = "pre-generations";

/// Materialize `generation` into a new directory under `harness.d/`: the
/// factory layer, then the generation's Andromeda-domain overlay (puts
/// replace, whiteouts remove), then every file and directory made
/// read-only. Written under a temporary name and renamed into place.
/// Returns the directory's name: `000017`, or `000017.1` and so on when a
/// directory of that generation is there already (it may be live; it is
/// never rewritten in place).
///
/// Takes the store's lock like every other write: two writers of views
/// (an apply and a drift repair) would otherwise prune each other's.
///
/// # Errors
/// The generation is missing or corrupt, the factory layer holds something
/// other than files and directories, `harness.d/` is not a private
/// directory of this user, or a write failed.
pub fn materialize(
    store: &GenerationStore,
    _lock: &StoreLock,
    layout: &Layout,
    generation: GenerationId,
) -> Result<String, ViewError> {
    store.check(generation)?;
    let manifest = store.manifest(generation)?;
    ensure_dir(&layout.views)?;
    check_owned(&layout.views)?;
    let name = fresh_name(&layout.views, generation)?;
    let tmp = layout.views.join(format!(".{name}.tmp"));
    remove_tree(&tmp)?;
    make_dir(&tmp)?;
    copy_factory(&layout.factory_harness, &tmp, Path::new(""))?;
    for entry in manifest
        .entries
        .iter()
        .filter(|e| e.domain == Domain::Andromeda)
    {
        let target = tmp.join(&entry.path);
        match &entry.op {
            EntryOp::Whiteout => remove_tree(&target)?,
            EntryOp::Put { sha256, mode, .. } => {
                let bytes = store.objects().get(sha256)?;
                make_parents(&tmp, &entry.path)?;
                remove_tree(&target)?;
                write_file(&target, &bytes, *mode)?;
            }
        }
    }
    seal(&tmp)?;
    let dest = layout.views.join(&name);
    fs::rename(&tmp, &dest).map_err(io_at(&dest))?;
    sync_dir(&layout.views)?;
    Ok(name)
}

/// Point the `harness` link at `harness.d/<name>`: a new link renamed over
/// the old one, so readers see the old tree or the new, never neither. A
/// `harness` that is still a real directory (before generations) is moved
/// to `harness.d/pre-generations` first and kept for the operator.
///
/// # Errors
/// `name` is not a materialized directory, `harness.d/` or the link's
/// directory is not this user's alone to write, or the switch failed.
pub fn activate(_lock: &StoreLock, layout: &Layout, name: &str) -> Result<(), ViewError> {
    let dir = layout.views.join(name);
    check_owned(&layout.views)?;
    check_owned(layout.link.parent().unwrap_or(Path::new(".")))?;
    if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
        return Err(ViewError::Invalid(format!(
            "{} is not materialized",
            dir.display()
        )));
    }
    let parent = layout.link.parent().unwrap_or(Path::new("."));
    let target = link_target(layout, name);
    let tmp = parent.join(".harness.link.tmp");
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(&target, &tmp).map_err(io_at(&tmp))?;
    if fs::symlink_metadata(&layout.link).is_ok_and(|m| m.is_dir()) {
        let aside = free_name(&layout.views, LEGACY);
        fs::rename(&layout.link, &aside).map_err(io_at(&aside))?;
    }
    fs::rename(&tmp, &layout.link).map_err(io_at(&layout.link))?;
    sync_dir(parent)
}

/// What [`activate`] writes into the link for `harness.d/<name>`: relative
/// when the view directory sits next to the link, as it does in every
/// layout (the tree can then be moved or mounted elsewhere), absolute
/// otherwise.
fn link_target(layout: &Layout, name: &str) -> PathBuf {
    let parent = layout.link.parent().unwrap_or(Path::new("."));
    if layout.views.parent() == Some(parent) {
        Path::new(layout.views.file_name().unwrap_or_default()).join(name)
    } else {
        layout.views.join(name)
    }
}

/// The generation and directory the `harness` link points at, when it
/// points at a view exactly as [`activate`] writes it (`harness.d/<name>`).
/// A link anywhere else, even one whose last segment names a view
/// (`/x/000017`, `../../y/000017`), is `None`: not a view of this store,
/// to be replaced. Whoever reads the tree through the link (andromeda-init
/// as root, #214) checks it with this first.
///
/// # Errors
/// The link cannot be read.
pub fn linked_generation(layout: &Layout) -> Result<Option<(GenerationId, String)>, ViewError> {
    match fs::symlink_metadata(&layout.link) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io_at(&layout.link)(err)),
        Ok(meta) if !meta.file_type().is_symlink() => return Ok(None),
        Ok(_) => {}
    }
    let target = fs::read_link(&layout.link).map_err(io_at(&layout.link))?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    if target != link_target(layout, &name) {
        return Ok(None);
    }
    Ok(parse_view_name(&name).map(|g| (g, name)))
}

/// Materialize `generation`, switch the link to it, and keep in
/// `harness.d/` only it and what was linked before (§4.4: the current and
/// the previous generation). Returns the new directory's name.
///
/// # Errors
/// As [`materialize`] and [`activate`].
pub fn switch_to(
    store: &GenerationStore,
    lock: &StoreLock,
    layout: &Layout,
    generation: GenerationId,
) -> Result<String, ViewError> {
    let previous = linked_generation(layout)?.map(|(_, name)| name);
    let name = materialize(store, lock, layout, generation)?;
    activate(lock, layout, &name)?;
    prune(layout, &[Some(name.as_str()), previous.as_deref()])?;
    Ok(name)
}

/// At start (T08-3, T08-4): write generation 1 if the store is new, and
/// make sure the `harness` link points at a materialized `current` built
/// from the factory layer of this image. A view built from another factory
/// layer (a new image on the same state volume) is built again: what is in
/// effect is the image's factory layer with the overlay (§4.1). T08-14
/// makes that a generation of its own. Returns the current generation.
///
/// # Errors
/// The store, the factory layer or the view cannot be read or written.
pub fn ensure_active(
    store: &GenerationStore,
    layout: &Layout,
    now: DateTime<Utc>,
) -> Result<GenerationId, ViewError> {
    let lock = store.lock()?;
    let factory = tree_digest(&[
        ("andromeda", layout.factory_harness.as_path()),
        ("lisa", layout.factory_lisa.as_path()),
    ])
    .map_err(io_at(&layout.factory_harness))?;
    let current = store.init_factory(&lock, &factory, now)?;
    let same_factory = store.manifest(current)?.factory_digest == factory;
    match linked_generation(layout)? {
        Some((linked, name))
            if same_factory
                && linked == current
                && fs::symlink_metadata(layout.views.join(&name)).is_ok_and(|m| m.is_dir()) =>
        {
            prune(layout, &[Some(name.as_str())])?;
        }
        _ => {
            switch_to(store, &lock, layout, current)?;
        }
    }
    drop(lock);
    Ok(current)
}

/// Remove every materialized directory but `keep` (and leftovers of
/// interrupted runs). A moved-aside legacy tree is kept.
fn prune(layout: &Layout, keep: &[Option<&str>]) -> Result<(), ViewError> {
    match fs::symlink_metadata(&layout.views) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        _ => {}
    }
    // Never list, let alone remove, through a link or in a directory others
    // can write: every caller, the start that keeps its view too (#215
    // re-review).
    check_owned(&layout.views)?;
    let entries = fs::read_dir(&layout.views).map_err(io_at(&layout.views))?;
    for entry in entries {
        let entry = entry.map_err(io_at(&layout.views))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(LEGACY) || keep.contains(&Some(name.as_str())) {
            continue;
        }
        if parse_view_name(&name).is_some() || name.starts_with('.') {
            remove_tree(&entry.path())?;
        }
    }
    sync_dir(&layout.views)
}

/// `000017` or `000017.<k>`.
fn parse_view_name(name: &str) -> Option<GenerationId> {
    let number = name.split_once('.').map_or(name, |(n, k)| {
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_digit()) {
            ""
        } else {
            n
        }
    });
    if number.len() < 6 || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let generation = GenerationId::new(number.parse().ok()?).ok()?;
    (format!("{:06}", generation.get()) == number).then_some(generation)
}

fn fresh_name(views: &Path, generation: GenerationId) -> Result<String, ViewError> {
    let base = format!("{:06}", generation.get());
    if fs::symlink_metadata(views.join(&base)).is_err() {
        return Ok(base);
    }
    (1..1000)
        .map(|k| format!("{base}.{k}"))
        .find(|name| fs::symlink_metadata(views.join(name)).is_err())
        .ok_or_else(|| ViewError::Invalid(format!("no free name for generation {generation}")))
}

fn free_name(dir: &Path, base: &str) -> PathBuf {
    let mut path = dir.join(base);
    let mut k = 1;
    while fs::symlink_metadata(&path).is_ok() {
        path = dir.join(format!("{base}.{k}"));
        k += 1;
    }
    path
}

/// Copy the factory layer's regular files and directories. A missing
/// factory layer is empty; anything else in it (a symlink could lead the
/// view outside the tree) is refused.
fn copy_factory(src: &Path, dst: &Path, rel: &Path) -> Result<(), ViewError> {
    let dir = src.join(rel);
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
            make_dir(&dst.join(&path))?;
            copy_factory(src, dst, &path)?;
        } else if meta.is_file() {
            let bytes = fs::read(entry.path()).map_err(io_at(&entry.path()))?;
            write_file(&dst.join(&path), &bytes, meta.permissions().mode() & 0o777)?;
        } else {
            return Err(ViewError::Invalid(format!(
                "the factory layer has something other than a file or directory at {}",
                entry.path().display()
            )));
        }
    }
    Ok(())
}

/// The directories above `rel` under `root`; a file in the way (the factory
/// layer's, replaced by the overlay) is removed.
fn make_parents(root: &Path, rel: &str) -> Result<(), ViewError> {
    let mut path = root.to_owned();
    let segments: Vec<&str> = rel.split('/').collect();
    for segment in &segments[..segments.len().saturating_sub(1)] {
        path.push(segment);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                fs::remove_file(&path).map_err(io_at(&path))?;
                make_dir(&path)?;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => make_dir(&path)?,
            Err(err) => return Err(io_at(&path)(err)),
        }
    }
    Ok(())
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), ViewError> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(io_at(path))?;
    file.write_all(bytes).map_err(io_at(path))?;
    file.sync_all().map_err(io_at(path))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o777)).map_err(io_at(path))
}

fn make_dir(path: &Path) -> Result<(), ViewError> {
    fs::create_dir(path).map_err(io_at(path))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(io_at(path))
}

/// `path` is a real directory (not a link), owned by this user, that no
/// one else can write: everything below goes by path from here.
fn check_owned(path: &Path) -> Result<(), ViewError> {
    let meta = fs::symlink_metadata(path).map_err(io_at(path))?;
    let uid = rustix::process::geteuid().as_raw();
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o022 != 0 {
        return Err(ViewError::Invalid(format!(
            "{} must be a directory of uid {uid} that group and others cannot write",
            path.display()
        )));
    }
    Ok(())
}

fn ensure_dir(path: &Path) -> Result<(), ViewError> {
    match fs::create_dir(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(io_at(path)),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(io_at(path)(err)),
    }
}

/// Drop every write bit, files first, then each directory (0555), and sync
/// the directories.
fn seal(path: &Path) -> Result<(), ViewError> {
    let meta = fs::symlink_metadata(path).map_err(io_at(path))?;
    if meta.is_dir() {
        for entry in fs::read_dir(path).map_err(io_at(path))? {
            seal(&entry.map_err(io_at(path))?.path())?;
        }
        sync_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o555)).map_err(io_at(path))
    } else {
        let mode = meta.permissions().mode() & 0o555;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(io_at(path))
    }
}

/// Remove a file or a (possibly sealed) tree; absent is fine.
fn remove_tree(path: &Path) -> Result<(), ViewError> {
    let meta = match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other.map_err(io_at(path))?,
    };
    if meta.is_dir() {
        unseal(path)?;
        fs::remove_dir_all(path).map_err(io_at(path))
    } else {
        fs::remove_file(path).map_err(io_at(path))
    }
}

fn unseal(dir: &Path) -> Result<(), ViewError> {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(io_at(dir))?;
    for entry in fs::read_dir(dir).map_err(io_at(dir))? {
        let entry = entry.map_err(io_at(dir))?;
        if entry.file_type().map_err(io_at(dir))?.is_dir() {
            unseal(&entry.path())?;
        }
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), ViewError> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(io_at(dir))
}
