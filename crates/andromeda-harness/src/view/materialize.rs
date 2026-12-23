//! `harness.d/<N>/` and the `harness` link.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use andromeda_core::{GenerationId, Paths};
use chrono::{DateTime, Utc};

use crate::store::{
    Digest, Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source, StoreError, StoreLock,
    TreeIndex,
};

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

/// How the view the `harness` link names differs from a generation (T08
/// §4.9, T08-13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewDamage {
    /// The link is missing or not a link, or names another generation or a
    /// directory that is not there. `paths` is then empty: there is no tree
    /// to compare.
    pub link: bool,
    /// Paths in the view whose kind, mode bits or content differ from what
    /// [`materialize`] makes of the generation, or that only one side has.
    pub paths: Vec<String>,
}

/// Whether the view the `harness` link names is still what [`materialize`]
/// made of `generation`: the factory layer with the overlay on top, sealed.
/// Every file is hashed; directories count only through what they hold.
///
/// # Errors
/// The generation or the factory layer cannot be read.
pub fn damage(
    store: &GenerationStore,
    layout: &Layout,
    generation: GenerationId,
) -> Result<Option<ViewDamage>, ViewError> {
    // `linked_generation` goes by the target's last name only: the link
    // must be exactly what `activate` wrote, not a same-named tree
    // elsewhere.
    let linked = linked_generation(layout)?.filter(|(linked, name)| {
        *linked == generation
            && fs::read_link(&layout.link).is_ok_and(|t| t == link_target(layout, name))
            && fs::symlink_metadata(layout.views.join(name)).is_ok_and(|m| m.is_dir())
    });
    let Some((_, name)) = linked else {
        return Ok(Some(ViewDamage {
            link: true,
            paths: Vec::new(),
        }));
    };
    let want = expected_view(layout, &store.manifest(generation)?)?;
    let have = leaves(&layout.views.join(&name))?;
    let paths: Vec<String> = want
        .keys()
        .chain(have.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|path| want.get(*path) != have.get(*path))
        .cloned()
        .collect();
    Ok((!paths.is_empty()).then_some(ViewDamage { link: false, paths }))
}

/// Materialize `generation` again and switch to it. The damaged copy goes;
/// the newest view of an older generation stays (§4.4: the current and the
/// previous). Returns the new directory's name.
pub(crate) fn rematerialize(
    store: &GenerationStore,
    lock: &StoreLock,
    layout: &Layout,
    generation: GenerationId,
) -> Result<String, ViewError> {
    let name = materialize(store, lock, layout, generation)?;
    activate(lock, layout, &name)?;
    let previous = previous_view(layout, generation)?;
    prune(layout, &[Some(name.as_str()), previous.as_deref()])?;
    Ok(name)
}

/// The directory under `harness.d/` holding a view of `generation`: the
/// one the link names when it names one of that generation's, otherwise
/// the newest kept one (`000017.2` over `000017.1` over `000017`); `None`
/// when there is none (§4.4 keeps the current and the previous
/// generation's). Views are sealed, so a file in one is that generation's,
/// whatever the link names later (T02-15, `tool_exec`).
///
/// # Errors
/// The link or `harness.d/` cannot be read.
pub(crate) fn view_of(
    layout: &Layout,
    generation: GenerationId,
) -> Result<Option<String>, ViewError> {
    if let Some((linked, name)) = linked_generation(layout)?
        && linked == generation
        && fs::symlink_metadata(layout.views.join(&name)).is_ok_and(|m| m.is_dir())
    {
        return Ok(Some(name));
    }
    let entries = match fs::read_dir(&layout.views) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other.map_err(io_at(&layout.views))?,
    };
    let mut best: Option<(u32, String)> = None;
    for entry in entries {
        let entry = entry.map_err(io_at(&layout.views))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if parse_view_name(&name) != Some(generation)
            || !entry.file_type().map_err(io_at(&entry.path()))?.is_dir()
        {
            continue;
        }
        let Some(k) = name
            .split_once('.')
            .map_or(Some(0), |(_, k)| k.parse::<u32>().ok())
        else {
            continue;
        };
        if best.as_ref().is_none_or(|(newest, _)| k > *newest) {
            best = Some((k, name));
        }
    }
    Ok(best.map(|(_, name)| name))
}

fn previous_view(layout: &Layout, generation: GenerationId) -> Result<Option<String>, ViewError> {
    let entries = match fs::read_dir(&layout.views) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other.map_err(io_at(&layout.views))?,
    };
    let mut best: Option<(GenerationId, String)> = None;
    for entry in entries {
        let name = entry
            .map_err(io_at(&layout.views))?
            .file_name()
            .to_string_lossy()
            .into_owned();
        if let Some(older) = parse_view_name(&name).filter(|g| *g < generation)
            && best
                .as_ref()
                .is_none_or(|(g, n)| (older, name.as_str()) > (*g, n.as_str()))
        {
            best = Some((older, name));
        }
    }
    Ok(best.map(|(_, name)| name))
}

/// One non-directory entry of a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Leaf {
    File {
        mode: u32,
        digest: Digest,
    },
    Link(PathBuf),
    /// Anything else, or something that could not be read.
    Other,
}

/// The leaves a view of `manifest` holds, as [`materialize`] makes them:
/// the factory layer, each overlay entry replacing what is at and below
/// its path (a factory file where the overlay needs a directory gives
/// way), and every mode sealed.
fn expected_view(
    layout: &Layout,
    manifest: &Manifest,
) -> Result<BTreeMap<String, Leaf>, ViewError> {
    let mut want = leaves(&layout.factory_harness)?;
    for leaf in want.values_mut() {
        if let Leaf::File { mode, .. } = leaf {
            *mode &= 0o555;
        }
    }
    for entry in manifest
        .entries
        .iter()
        .filter(|e| e.domain == Domain::Andromeda)
    {
        let below = format!("{}/", entry.path);
        want.retain(|path, _| *path != entry.path && !path.starts_with(&below));
        if let EntryOp::Put { sha256, mode, .. } = &entry.op {
            for (at, _) in entry.path.match_indices('/') {
                want.remove(&entry.path[..at]);
            }
            want.insert(
                entry.path.clone(),
                Leaf::File {
                    mode: mode & 0o555,
                    digest: sha256.clone(),
                },
            );
        }
    }
    Ok(want)
}

/// Every non-directory entry below `root`, by relative path; a missing
/// root is empty. What cannot be read counts as [`Leaf::Other`], so it
/// differs.
fn leaves(root: &Path) -> Result<BTreeMap<String, Leaf>, ViewError> {
    let mut out = BTreeMap::new();
    match fs::symlink_metadata(root) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_at(root)(err)),
        Ok(_) => leaves_into(root, "", &mut out),
    }
    Ok(out)
}

fn leaves_into(dir: &Path, rel: &str, out: &mut BTreeMap<String, Leaf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        out.insert(rel.to_owned(), Leaf::Other);
        return;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            out.insert(rel.to_owned(), Leaf::Other);
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let leaf = match fs::symlink_metadata(entry.path()) {
            Ok(meta) if meta.is_dir() => {
                leaves_into(&entry.path(), &path, out);
                continue;
            }
            Ok(meta) if meta.is_file() => match fs::read(entry.path()) {
                Ok(bytes) => Leaf::File {
                    mode: meta.permissions().mode() & 0o7777,
                    digest: Digest::of(&bytes),
                },
                Err(_) => Leaf::Other,
            },
            Ok(meta) if meta.file_type().is_symlink() => {
                fs::read_link(entry.path()).map_or(Leaf::Other, Leaf::Link)
            }
            _ => Leaf::Other,
        };
        out.insert(path, leaf);
    }
}

/// What a start did about a new factory layer (T08 §4.1, §4.12, T08-14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactoryUpdate {
    /// The new generation, now current, with source `factory_update`.
    pub generation: GenerationId,
    /// Overlay entries (`<domain>:<path>`) whose path the new factory
    /// layer also changed. The overlay wins, a whiteout stays (§9 #2).
    pub conflicts: Vec<String>,
    /// Set when the overlay did not pass the check on the new factory
    /// layer: the new generation is the factory layer alone, and this says
    /// why. The overlay is still in earlier generations, for a rollback
    /// once it is fixed. The operator must be told.
    pub overlay_dropped: Option<String>,
    /// `conflicts` compares the old factory layer's listing with the new
    /// one; false when that listing could not be read (a store from before
    /// listings were kept, or a damaged one), and every overlay path under
    /// the new layer was counted (ADR 0007: an upper bound, not a fact).
    pub conflicts_exact: bool,
}

/// What a start found and did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    pub current: GenerationId,
    /// A new factory layer came with the image, at this start.
    pub factory_update: Option<FactoryUpdate>,
    /// `current` is a `factory_update` generation without a verification
    /// result: made at this start, or at one that ended before verifying.
    /// The daemon runs the verification (§4.8, T08-9) whenever this is set,
    /// so a crash cannot leave it unverified for good.
    pub unverified_update: bool,
    /// While `unverified_update` is set and that generation dropped the
    /// overlay (§4.12): why. Derived from the store at every start, like
    /// `unverified_update`, so a start that fails after dropping it cannot
    /// lose the notice the operator must get (#219 re-review).
    pub overlay_dropped: Option<String>,
}

/// The title of a `factory_update` generation that dropped the overlay;
/// the reason follows.
const DROPPED: &str = "factory layer update without the overlay: ";

/// At start (T08-3, T08-4, T08-14), with the default check
/// ([`check_view`]): write generation 1 if the store is new, handle a new
/// factory layer, and make sure the `harness` link points at a
/// materialized `current`.
///
/// # Errors
/// The store, the factory layer or the view cannot be read or written.
pub fn ensure_active(
    store: &GenerationStore,
    layout: &Layout,
    now: DateTime<Utc>,
) -> Result<Started, ViewError> {
    ensure_active_with(store, layout, now, &check_view)
}

/// [`ensure_active`] with the check a new factory layer's generation must
/// pass before it is activated.
///
/// # Errors
/// As [`ensure_active`].
pub fn ensure_active_with(
    store: &GenerationStore,
    layout: &Layout,
    now: DateTime<Utc>,
    check: &dyn Fn(&Path) -> Result<(), String>,
) -> Result<Started, ViewError> {
    let lock = store.lock()?;
    let index = TreeIndex::of(&[
        (ANDROMEDA, layout.factory_harness.as_path()),
        (LISA, layout.factory_lisa.as_path()),
    ])
    .map_err(io_at(&layout.factory_harness))?;
    let digest = store.save_factory_index(&lock, &index)?;
    let mut current = store.init_factory(&lock, &digest, now)?;
    let manifest = store.manifest(current)?;
    let mut factory_update = None;
    let mut fresh = None;
    if manifest.factory_digest != digest {
        let (update, name) = update_factory(store, &lock, layout, &manifest, &index, now, check)?;
        current = update.generation;
        fresh = name;
        factory_update = Some(update);
    }
    match (linked_generation(layout)?, fresh) {
        (_, Some(name)) => {
            let previous = linked_generation(layout)?.map(|(_, n)| n);
            activate(&lock, layout, &name)?;
            prune(layout, &[Some(name.as_str()), previous.as_deref()])?;
        }
        (Some((linked, name)), None)
            if linked == current
                && fs::symlink_metadata(layout.views.join(&name)).is_ok_and(|m| m.is_dir()) =>
        {
            prune(layout, &[Some(name.as_str())])?;
        }
        _ => {
            switch_to(store, &lock, layout, current)?;
        }
    }
    let meta = store.meta(current)?;
    let unverified_update =
        matches!(meta.source, Source::FactoryUpdate {}) && meta.verify.is_none();
    let overlay_dropped = if unverified_update {
        meta.title.strip_prefix(DROPPED).map(str::to_owned)
    } else {
        None
    };
    drop(lock);
    Ok(Started {
        current,
        factory_update,
        unverified_update,
        overlay_dropped,
    })
}

/// The overlay entries (`<domain>:<path>`) a factory change touches: a
/// changed factory path at the entry, below it (a whiteout or put over a
/// directory the image changed), or above it (a directory of the overlay
/// the image turned into a file, §9 #2).
fn conflicting(
    entries: &[Entry],
    changed: &std::collections::BTreeSet<(String, String)>,
) -> Vec<String> {
    entries
        .iter()
        .filter(|e| {
            let domain = label(e.domain);
            changed.iter().any(|(l, path)| {
                l == domain
                    && (*path == e.path
                        || path.starts_with(&format!("{}/", e.path))
                        || e.path.starts_with(&format!("{path}/")))
            })
        })
        .map(|e| format!("{}:{}", label(e.domain), e.path))
        .collect()
}

/// The conflicts of carrying `entries`, made against factory layer `old`,
/// over to factory layer `new` (a rollback to a generation of an earlier
/// image, T08-11). Without the listings to compare, every entry counts.
pub(crate) fn conflicts_between(
    store: &GenerationStore,
    entries: &[Entry],
    old: &crate::store::Digest,
    new: &crate::store::Digest,
) -> Vec<String> {
    if old == new {
        return Vec::new();
    }
    let listing = |d| store.factory_index(d).ok().flatten();
    let changed = match (listing(old), listing(new)) {
        (Some(old), Some(new)) => old.changed(&new),
        (None, Some(new)) => new.paths(),
        (_, None) => {
            return entries
                .iter()
                .map(|e| format!("{}:{}", label(e.domain), e.path))
                .collect();
        }
    };
    conflicting(entries, &changed)
}

const ANDROMEDA: &str = "andromeda";
const LISA: &str = "lisa";

fn label(domain: Domain) -> &'static str {
    match domain {
        Domain::Andromeda => ANDROMEDA,
        Domain::Lisa => LISA,
    }
}

/// A new factory layer: generation N+1 with the same overlay (source
/// `factory_update`, conflicts listed), checked once materialized. If the
/// check fails, N+2 is the factory layer alone (§4.12). Returns the update
/// and the name of a view already materialized for it, if any.
#[allow(clippy::too_many_arguments)]
fn update_factory(
    store: &GenerationStore,
    lock: &StoreLock,
    layout: &Layout,
    manifest: &Manifest,
    index: &TreeIndex,
    now: DateTime<Utc>,
    check: &dyn Fn(&Path) -> Result<(), String>,
) -> Result<(FactoryUpdate, Option<String>), ViewError> {
    // Without a usable old listing (a store from before listings were
    // kept, or one damaged since: it only feeds this advisory list), every
    // path of the new layer counts as changed.
    let (changed, conflicts_exact) = match store.factory_index(&manifest.factory_digest) {
        Ok(Some(old)) => (old.changed(index), true),
        Ok(None) | Err(_) => (index.paths(), false),
    };
    let conflicts = conflicting(&manifest.entries, &changed);
    let digest = index.digest();
    // The overlay is carried over unchanged, and so is its review flag
    // (§4.9): content from a tainted session stays on the review list.
    let tainted = store.meta(manifest.generation)?.tainted;
    let title = "factory layer update";
    // An overlay whose objects are corrupt cannot be written again (§4.12),
    // and one that cannot be built on the new layer or does not pass the
    // check is no better: in each case the overlay is dropped and the start
    // goes on, instead of failing (and leaving a generation) every time.
    let written = match pending_update(store, manifest, &digest, title)? {
        Some(pending) => Ok(pending),
        None => write_update(
            store,
            lock,
            manifest.generation,
            manifest.entries.clone(),
            &Update {
                digest: &digest,
                conflicts: &conflicts,
                title: title.into(),
                tainted,
                now,
            },
        ),
    };
    let first = match written {
        Ok(first) => Ok(first),
        Err(ViewError::Store(err @ StoreError::Corrupt { .. })) => Err(err.to_string()),
        Err(err) => return Err(err),
    };
    let built = match first.clone() {
        Err(reason) => Err(reason),
        Ok(first) => match materialize(store, lock, layout, first) {
            // The environment (a full disk, an I/O error, in the view or
            // in the store) is no reason to drop the overlay: this start
            // fails, the next tries again (#219 re-review).
            Err(err @ (ViewError::Io { .. } | ViewError::Store(StoreError::Io { .. }))) => {
                return Err(err);
            }
            Err(err) => Err(err.to_string()),
            Ok(name) => match check(&layout.views.join(&name)) {
                Ok(()) => Ok((first, name)),
                Err(reason) => {
                    let _ = remove_tree(&layout.views.join(&name));
                    Err(reason)
                }
            },
        },
    };
    match built {
        Ok((first, name)) => {
            store.set_current(lock, first)?;
            Ok((
                FactoryUpdate {
                    generation: first,
                    conflicts,
                    overlay_dropped: None,
                    conflicts_exact,
                },
                Some(name),
            ))
        }
        Err(reason) => {
            let dropped: Vec<String> = manifest
                .entries
                .iter()
                .map(|e| format!("{}:{}", label(e.domain), e.path))
                .collect();
            let title = format!("{DROPPED}{reason}");
            let second = write_update(
                store,
                lock,
                first.unwrap_or(manifest.generation),
                Vec::new(),
                &Update {
                    digest: &digest,
                    conflicts: &dropped,
                    title,
                    // The factory layer alone: nothing from a session.
                    tainted: false,
                    now,
                },
            )?;
            store.set_current(lock, second)?;
            Ok((
                FactoryUpdate {
                    generation: second,
                    conflicts: dropped,
                    overlay_dropped: Some(reason),
                    // The whole overlay, listed exactly.
                    conflicts_exact: true,
                },
                None,
            ))
        }
    }
}

/// What making `generation` current as a factory update found (T08-14),
/// re-derived from the store: for a start that made it current and ended
/// before its `generation.activated` record was written (#410 review). The
/// conflicts and a dropped overlay's reason are its metadata's.
/// `conflicts_exact` is only claimed when known (ADR 0007): a dropped
/// overlay's record has no conflicts, so exact; otherwise both factory
/// listings must read now and the conflicts recomputed from them must be
/// the stored ones, so an upper bound stored at an update whose old listing
/// failed to read (even transiently) is never called exact. `None` unless
/// it is a `factory_update` generation.
///
/// # Errors
/// Its metadata cannot be read.
pub fn factory_update_of(
    store: &GenerationStore,
    generation: GenerationId,
) -> Result<Option<FactoryUpdate>, ViewError> {
    let meta = store.meta(generation)?;
    if !matches!(meta.source, Source::FactoryUpdate {}) {
        return Ok(None);
    }
    let overlay_dropped = meta.title.strip_prefix(DROPPED).map(str::to_owned);
    // A dropped overlay stores the whole dropped list, not `conflicting`:
    // it re-derives as exact (zero conflicts), as when it was recorded.
    let conflicts_exact = overlay_dropped.is_some() || recomputed_equal(store, generation, &meta);
    Ok(Some(FactoryUpdate {
        generation,
        conflicts: meta.factory_conflicts,
        overlay_dropped,
        conflicts_exact,
    }))
}

/// Whether `meta.factory_conflicts` (of the factory update `generation`) is
/// what the parent's overlay and both factory listings give now; false
/// when anything of that cannot be read.
fn recomputed_equal(store: &GenerationStore, generation: GenerationId, meta: &Meta) -> bool {
    let Some(parent) = meta.parent else {
        return false;
    };
    let (Ok(parent), Ok(this)) = (store.manifest(parent), store.manifest(generation)) else {
        return false;
    };
    let (Ok(Some(old)), Ok(Some(new))) = (
        store.factory_index(&parent.factory_digest),
        store.factory_index(&this.factory_digest),
    ) else {
        return false;
    };
    conflicting(&parent.entries, &old.changed(&new)) == meta.factory_conflicts
}

/// The `factory_update` generation an earlier start wrote for this layer
/// and never made current (it failed in between, e.g. an I/O error while
/// the view was built): reused, so a start that keeps failing does not
/// leave one more generation each time, which pruning would then count
/// among the newest (#219 re-review). It has the current generation as
/// parent, the same factory digest, the overlay unchanged, the same title
/// and no verification. One that cannot be read is not reused.
fn pending_update(
    store: &GenerationStore,
    manifest: &Manifest,
    digest: &crate::store::Digest,
    title: &str,
) -> Result<Option<GenerationId>, ViewError> {
    for generation in store.list()?.into_iter().rev() {
        if generation <= manifest.generation {
            break;
        }
        let Ok(meta) = store.meta(generation) else {
            continue;
        };
        if meta.parent != Some(manifest.generation)
            || !matches!(meta.source, Source::FactoryUpdate {})
            || meta.verify.is_some()
            || meta.title != title
        {
            continue;
        }
        if let Ok(pending) = store.manifest(generation)
            && pending.factory_digest == *digest
            && pending.entries == manifest.entries
        {
            return Ok(Some(generation));
        }
    }
    Ok(None)
}

/// What a `factory_update` generation records besides its overlay.
struct Update<'a> {
    digest: &'a crate::store::Digest,
    conflicts: &'a [String],
    title: String,
    tainted: bool,
    now: DateTime<Utc>,
}

fn write_update(
    store: &GenerationStore,
    lock: &StoreLock,
    parent: GenerationId,
    entries: Vec<Entry>,
    update: &Update<'_>,
) -> Result<GenerationId, ViewError> {
    let generation = store.next_id()?;
    store.write(
        lock,
        &Manifest {
            generation,
            factory_digest: update.digest.clone(),
            entries,
        },
        &Meta {
            generation,
            parent: Some(parent),
            created_at: update.now,
            source: Source::FactoryUpdate {},
            proposer: "system".into(),
            session: None,
            tainted: update.tainted,
            classification: None,
            title: update.title.clone(),
            verify: None,
            factory_conflicts: update.conflicts.to_vec(),
            marked_good_at: None,
        },
    )?;
    Ok(generation)
}

/// The default check of a materialized view: every manifest this crate
/// defines parses (T08 §4.3, V5): `harness.toml`, `packages.toml` and each
/// `tools/<name>/tool.toml`.
///
/// # Errors
/// The first that does not parse, or cannot be read.
pub fn check_view(view: &Path) -> Result<(), String> {
    let read =
        |path: &Path| fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()));
    if view.join("harness.toml").is_file() {
        crate::HarnessToml::parse(&read(&view.join("harness.toml"))?, false)
            .map_err(|e| e.to_string())?;
    }
    if view.join("packages.toml").is_file() {
        crate::PackagesToml::parse(&read(&view.join("packages.toml"))?)
            .map_err(|e| e.to_string())?;
    }
    let tools = view.join("tools");
    if tools.is_dir() {
        for entry in fs::read_dir(&tools).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let manifest = entry.path().join("tool.toml");
            if manifest.is_file() {
                crate::ToolManifest::parse(&name, &read(&manifest)?).map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

/// Remove every view of `generation` (`000017`, `000017.1`, …): a
/// generation that was discarded (T08-8 recovery). Like [`prune`], it
/// lists `harness.d` only once it is checked (#243 re-review).
pub(crate) fn remove_views_of(layout: &Layout, generation: GenerationId) -> Result<(), ViewError> {
    match fs::symlink_metadata(&layout.views) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        _ => {}
    }
    check_owned(&layout.views)?;
    let entries = fs::read_dir(&layout.views).map_err(io_at(&layout.views))?;
    for entry in entries {
        let entry = entry.map_err(io_at(&layout.views))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if parse_view_name(&name) == Some(generation) {
            remove_tree(&entry.path())?;
        }
    }
    sync_dir(&layout.views)
}

/// Remove `harness.d/<name>` (a view that never became live).
pub(crate) fn remove_view(layout: &Layout, name: &str) -> Result<(), ViewError> {
    check_owned(&layout.views)?;
    remove_tree(&layout.views.join(name))?;
    sync_dir(&layout.views)
}

/// Remove every materialized directory but `keep` (and leftovers of
/// interrupted runs). A moved-aside legacy tree is kept.
pub(crate) fn prune(layout: &Layout, keep: &[Option<&str>]) -> Result<(), ViewError> {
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
        // Nothing there; or a file where a directory on the way was (a
        // whiteout below a path the new factory layer turned into a file).
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(());
        }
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
