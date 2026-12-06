//! Drift (T08 §4.9, T08-13): tracked content that differs from the current
//! generation without having gone through the pipeline.
//!
//! The daemon calls [`scan`] every `[drift] scan_interval_seconds` and acts
//! on what it finds:
//! - **free** content, the skill text `skills/<slug>/SKILL.md` that LISA may
//!   write (new slugs and deletions included): after 10 s of coalescing,
//!   [`adopt`] makes it generation N+1 with source `drift`. Nothing is
//!   restarted or verified; the audit records `drift.adopted`;
//! - **protected** content, every other path T11 counts as generation
//!   content, and anything but a plain file of its own on a tracked path:
//!   [`revert`] puts the generation's content back at once and hands back
//!   what it found, for a pending change; the audit records
//!   `drift.reverted`;
//! - a damaged **view** in `harness.d/`: [`repair_view`] materializes it
//!   again at once.
//!
//! The scan only reads. [`adopt`] and [`revert`] look again under the
//! store's lock and act only on what still differs, so a scan that raced
//! LISA, or an apply, does no harm. While an apply's journal is pending,
//! all three refuse ([`ApplyError::RecoveryPending`]).
//!
//! The LISA domain is reached only through `lisa.rs`: directory handles
//! opened with `O_NOFOLLOW`. Nothing is read, written or removed through a
//! link, symbolic or hard: a link on a tracked path is protected drift and
//! is removed itself; a file with a second name is never read.
//!
//! What the scan leaves alone:
//! - untracked paths (`memory/`, `soul/`, `sessions/` and the rest of
//!   LISA's own state) and Ring 0 fixed ones (`.home/`, `config.env`): not
//!   looked at, not reported;
//! - immutable paths (`plugins/andromeda/**`, `skills/andromeda-*/**`):
//!   not looked at, not reported, never touched;
//! - denied paths (`skills/<slug>/tool.js`, `approved.json`, a skill or
//!   plugin name T11 refuses): reported in [`Drift::skipped`] with T11's
//!   reason, never read, adopted or removed.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::Path;

use andromeda_core::{ChangeId, GenerationId};
use andromeda_lisa::layout::{Category, classify};
use chrono::{DateTime, Utc};

use super::lisa::{self, Content, FileStat, LisaError, Node, Parent};
use super::{Applied, ApplyError, ApplyLayout, Current, Packages, finish};
use crate::change::{MAX_FILE_BYTES, MAX_TOTAL_BYTES, WireOp, encode_base64};
use crate::store::{
    Digest, Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source, StoreError,
};
use crate::view::ViewDamage;

/// Skill text over this size is neither adopted nor reverted; the same
/// limit as one file of a change.
const FILE_LIMIT: u64 = MAX_FILE_BYTES as u64;

/// What one scan found against the current generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drift {
    pub generation: GenerationId,
    /// Skill text that differs, is new or was deleted: for [`adopt`].
    pub free: Vec<String>,
    /// For [`revert`]: protected content that differs, is new or was
    /// deleted, or holds a file of the kernel's with the wrong owner or
    /// mode; and any tracked path, free ones too, holding a link, a file
    /// with a second name, a special file, a directory where a file
    /// belongs or something else where a directory belongs. Such a
    /// directory is reported itself, not what is below it.
    pub protected: Vec<String>,
    /// The materialized view, when it is not the generation's.
    pub view: Option<ViewDamage>,
    /// What the scan found and leaves alone.
    pub skipped: Vec<Skipped>,
}

impl Drift {
    /// Nothing to adopt, revert or repair.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.free.is_empty() && self.protected.is_empty() && self.view.is_none()
    }
}

/// A path the scan neither adopts nor reverts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub path: String,
    pub why: SkipReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    /// T11 never accepts this path (executable skills, a refused name):
    /// never read, adopted or removed. The reason is T11's.
    Denied(&'static str),
    /// Skill text over the size of one file of a change: not adopted.
    TooLarge(u64),
    /// It could not be read, for example a directory `lisa` closed to the
    /// kernel. Nothing below it counts as deleted.
    Unreadable(String),
}

/// What [`adopt`] made current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adopted {
    /// Generation N+1, source `drift`. `affected` lists only skills: LISA
    /// reloads them itself.
    pub applied: Applied,
    /// The skill text it took in, written or deleted.
    pub paths: Vec<String>,
}

/// What sat on a reverted path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Deleted.
    Absent,
    File {
        mode: u32,
        size: u64,
        /// The number of names: above 1, the file was never read.
        links: u64,
        /// `None` when not read: a second name, or over the size limits
        /// (2 MiB a file, 8 MiB in one call, as for a change).
        content: Option<Vec<u8>>,
    },
    /// A symbolic link, removed itself; the target is as the link read.
    Link {
        target: String,
    },
    Directory,
    /// A FIFO, socket or device.
    Other,
}

/// One path [`revert`] put back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reverted {
    pub path: String,
    pub found: Found,
    /// The generation has content here (or below, for a directory) and it
    /// was put back; otherwise what was found was removed.
    pub restored: bool,
    /// The content was the generation's; only the owner or mode bits
    /// differed. There is nothing to propose.
    pub metadata_only: bool,
}

impl Reverted {
    /// The operation a pending change carries for what was found
    /// (§4.9: proposer harness, tainted; T08-7 owns the change): a put of
    /// the content that was there, or a delete when the file was deleted.
    /// `None` when there is nothing a change can carry: a link, a
    /// directory, content not read, only metadata, or a path a change may
    /// not name (`skills/<slug>` itself).
    #[must_use]
    pub fn operation(&self) -> Option<WireOp> {
        if self.metadata_only {
            return None;
        }
        crate::change::classify_path(Domain::Lisa, &self.path).ok()?;
        match &self.found {
            Found::Absent => Some(WireOp::Delete {
                domain: Domain::Lisa,
                path: self.path.clone(),
            }),
            Found::File {
                mode,
                content: Some(bytes),
                ..
            } => Some(WireOp::Put {
                domain: Domain::Lisa,
                path: self.path.clone(),
                mode: if mode & 0o111 == 0 { "0644" } else { "0755" }.into(),
                content_b64: encode_base64(bytes),
            }),
            _ => None,
        }
    }
}

/// What [`revert`] did.
#[derive(Debug, Default)]
pub struct Reverts {
    pub reverted: Vec<Reverted>,
    /// Paths that could not be put back; the next scan finds them again.
    pub failed: Vec<(String, ApplyError)>,
}

/// A tracked file of the generation: LISA-domain puts that T11 counts as
/// generation content (the LISA domain has no factory layer of tracked
/// files, so the overlay is all of it).
#[derive(Debug, Clone)]
struct Want {
    sha256: Digest,
    mode: u32,
    size: u64,
}

fn tracked(manifest: &Manifest) -> BTreeMap<String, Want> {
    manifest
        .entries
        .iter()
        .filter(|e| e.domain == Domain::Lisa)
        .filter(|e| {
            classify(Path::new(&e.path))
                .is_ok_and(|c| matches!(c.category, Category::Protected | Category::Free))
        })
        .filter_map(|e| match &e.op {
            EntryOp::Put { sha256, mode, size } => Some((
                e.path.clone(),
                Want {
                    sha256: sha256.clone(),
                    mode: *mode,
                    size: *size,
                },
            )),
            EntryOp::Whiteout => None,
        })
        .collect()
}

fn below<'a>(want: &'a BTreeMap<String, Want>, path: &str) -> Vec<(&'a String, &'a Want)> {
    let prefix = format!("{path}/");
    want.range(prefix.clone()..)
        .take_while(|(p, _)| p.starts_with(&prefix))
        .collect()
}

fn current(store: &GenerationStore) -> Result<GenerationId, ApplyError> {
    Ok(store
        .pointers()?
        .current
        .ok_or_else(|| StoreError::Invalid("no current generation".into()))?)
}

/// An apply's journal is still there, so the LISA domain may hold part of
/// a generation that never became current: recover first.
fn unfinished(layout: &ApplyLayout) -> Result<(), ApplyError> {
    super::no_journal(layout)
}

/// Compare the tracked content on disk, and the view, with the current
/// generation. Holds the store's lock (an apply is never seen half done)
/// and writes nothing.
///
/// # Errors
/// An apply's journal is pending (`RecoveryPending`: call
/// [`super::recover`]); the store, the view or `LISA_HOME` cannot be read;
/// `skills/` or `plugins/` is not a directory (`lisa_tree_unsafe`: T04's
/// preflight keeps them).
pub fn scan(store: &GenerationStore, layout: &ApplyLayout) -> Result<Drift, ApplyError> {
    let _lock = store.lock()?;
    unfinished(layout)?;
    let generation = current(store)?;
    let manifest = store.manifest(generation)?;
    let want = tracked(&manifest);
    let mut walker = Walker {
        want: &want,
        uid: rustix::process::geteuid().as_raw(),
        free: BTreeSet::new(),
        protected: BTreeSet::new(),
        skipped: Vec::new(),
        seen: BTreeSet::new(),
        whole: Vec::new(),
    };
    let root = lisa::open_root(&layout.lisa_home)?;
    walker.children(&root, "", 0)?;
    let (free, protected, skipped) = walker.finish();
    let view = crate::view::damage(store, &layout.view, generation)?;
    Ok(Drift {
        generation,
        free,
        protected,
        view,
        skipped,
    })
}

struct Walker<'a> {
    want: &'a BTreeMap<String, Want>,
    /// The kernel's uid: the owner of every protected file it writes.
    uid: u32,
    free: BTreeSet<String>,
    protected: BTreeSet<String>,
    skipped: Vec<Skipped>,
    /// Tracked files found on disk.
    seen: BTreeSet<String>,
    /// Paths accounted for with all below them: reported whole, skipped.
    whole: Vec<String>,
}

impl Walker<'_> {
    fn children(&mut self, dir: &OwnedFd, path: &str, depth: usize) -> Result<(), LisaError> {
        let names = match lisa::names(dir, path) {
            Ok(names) => names,
            Err(err) if depth > 0 => {
                self.skip(path, SkipReason::Unreadable(err.to_string()));
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        for name in names {
            match name {
                Ok(name) if depth == 0 => self.visit(dir, &name, &name, 1)?,
                Ok(name) => self.visit(dir, &format!("{path}/{name}"), &name, depth + 1)?,
                // Not UTF-8: no path T11 tracks. Below `skills/` and
                // `plugins/` it is reported; at the root it is LISA's own.
                Err(lossy) if depth > 0 => self.skip(
                    &format!("{path}/{lossy}"),
                    SkipReason::Unreadable("the name is not UTF-8".into()),
                ),
                Err(_) => {}
            }
        }
        Ok(())
    }

    fn visit(
        &mut self,
        dir: &OwnedFd,
        path: &str,
        name: &str,
        depth: usize,
    ) -> Result<(), LisaError> {
        let Ok(class) = classify(Path::new(path)) else {
            return Ok(());
        };
        match class.category {
            // Never looked at: Ring 0, and LISA's own state.
            Category::Immutable | Category::Ring0Fixed | Category::Untracked => return Ok(()),
            Category::Denied => {
                self.skip(
                    path,
                    SkipReason::Denied(class.reason.unwrap_or("not accepted")),
                );
                return Ok(());
            }
            // `skills/` and `plugins/` are T04's: anything but a directory
            // there fails the scan.
            Category::Structural if depth == 1 => {
                return match lisa::open_dir_at(dir, name, path)? {
                    Some(sub) => self.children(&sub, path, depth),
                    None => Ok(()),
                };
            }
            Category::Structural | Category::Protected | Category::Free => {}
        }
        let node = match lisa::stat_at(dir, name, path) {
            Ok(node) => node,
            Err(err) => {
                self.skip(path, SkipReason::Unreadable(err.to_string()));
                return Ok(());
            }
        };
        // T11 gives no directory mode where only a file belongs (the root
        // files, `SKILL.md`).
        let file_only =
            class.ownership.is_some_and(|o| o.dir_mode.is_none()) || self.want.contains_key(path);
        let dir_only = class.category == Category::Structural || !below(self.want, path).is_empty();
        match node {
            Node::Absent => {}
            Node::Directory if file_only || depth >= lisa::MAX_DEPTH => self.report_whole(path),
            Node::Directory => match lisa::open_dir_at(dir, name, path) {
                Ok(Some(sub)) => self.children(&sub, path, depth)?,
                Ok(None) => {}
                // Replaced by a link since it was seen.
                Err(LisaError::Unsafe { .. }) => self.report_whole(path),
                Err(err) => self.skip(path, SkipReason::Unreadable(err.to_string())),
            },
            Node::File(_) if dir_only => self.report_whole(path),
            Node::File(stat) => self.file(dir, path, name, class.category, stat),
            Node::Link | Node::Other => self.report_whole(path),
        }
        Ok(())
    }

    fn file(&mut self, dir: &OwnedFd, path: &str, name: &str, category: Category, stat: FileStat) {
        self.seen.insert(path.to_owned());
        let want = self.want.get(path);
        // `read_at` reads only a file with one name: a second name may be
        // a file outside LISA_HOME. Anything else is protected drift.
        if category != Category::Free {
            if !holds(self.uid, dir, name, path, stat, want) {
                self.protected.insert(path.to_owned());
            }
            return;
        }
        match lisa::read_at(dir, name, path, FILE_LIMIT) {
            Ok(Content::Bytes(_, bytes)) => {
                if want.is_none_or(|w| w.sha256 != Digest::of(&bytes)) {
                    self.free.insert(path.to_owned());
                }
            }
            Ok(Content::TooLarge(stat)) => self.skip(path, SkipReason::TooLarge(stat.size)),
            // A second name, or replaced since it was seen.
            Ok(Content::Not(_)) => {
                self.protected.insert(path.to_owned());
            }
            Err(err) => self.skip(path, SkipReason::Unreadable(err.to_string())),
        }
    }

    fn report_whole(&mut self, path: &str) {
        self.protected.insert(path.to_owned());
        self.whole.push(path.to_owned());
    }

    fn skip(&mut self, path: &str, why: SkipReason) {
        self.skipped.push(Skipped {
            path: path.to_owned(),
            why,
        });
        self.whole.push(path.to_owned());
    }

    fn accounted(&self, path: &str) -> bool {
        self.seen.contains(path)
            || self.whole.iter().any(|w| {
                path.strip_prefix(w.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
    }

    /// The generation's files not found: deleted.
    fn finish(mut self) -> (Vec<String>, Vec<String>, Vec<Skipped>) {
        for path in self.want.keys() {
            if self.accounted(path) {
                continue;
            }
            let free = classify(Path::new(path)).is_ok_and(|c| c.category == Category::Free);
            if free {
                self.free.insert(path.clone());
            } else {
                self.protected.insert(path.clone());
            }
        }
        (
            self.free.into_iter().collect(),
            self.protected.into_iter().collect(),
            self.skipped,
        )
    }
}

/// A protected file holds the generation's content and is the one the
/// kernel wrote: its owner, and the mode bits T11's table gives it.
fn holds(
    uid: u32,
    dir: &OwnedFd,
    name: &str,
    path: &str,
    stat: FileStat,
    want: Option<&Want>,
) -> bool {
    let Some(want) = want else {
        return false;
    };
    if stat.uid != uid
        || stat.mode != lisa::expected_mode(path, want.mode)
        || stat.size != want.size
    {
        return false;
    }
    matches!(
        lisa::read_at(dir, name, path, want.size),
        Ok(Content::Bytes(_, bytes)) if Digest::of(&bytes) == want.sha256
    )
}

/// Make the skill text at `paths` (from [`Drift::free`]) generation N+1,
/// source `drift`, proposer `harness`, `tainted` as given (§4.9: any
/// tainted harness session at the time). Each path is read again under
/// the lock; only a plain file of its own, reached through plain
/// directories, of at most 2 MiB, or its absence, is taken in, with mode
/// 0644. A path that no longer differs, or that holds anything else, is
/// left to the next scan. The LISA side already holds the content: nothing
/// is written there, nothing is restarted or verified.
///
/// Returns `None` when nothing was left to adopt.
///
/// # Errors
/// A path is not free content (nothing is done then); an apply's journal
/// is pending; the store or the view cannot be written.
pub fn adopt(
    store: &GenerationStore,
    layout: &ApplyLayout,
    paths: &[String],
    tainted: bool,
    now: DateTime<Utc>,
) -> Result<Option<Adopted>, ApplyError> {
    for path in paths {
        lisa::check_free(path)?;
    }
    let lock = store.lock()?;
    unfinished(layout)?;
    let previous = current(store)?;
    let base = store.manifest(previous)?;
    let mut entries: BTreeMap<(Domain, String), EntryOp> = base
        .entries
        .iter()
        .map(|e| ((e.domain, e.path.clone()), e.op.clone()))
        .collect();
    let mut adopted = Vec::new();
    for path in paths.iter().collect::<BTreeSet<_>>() {
        let key = (Domain::Lisa, path.clone());
        let had = match entries.get(&key) {
            Some(EntryOp::Put { sha256, .. }) => Some(sha256.clone()),
            _ => None,
        };
        let Some(now_there) = free_content(&layout.lisa_home, path) else {
            continue;
        };
        match now_there {
            FreeNow::Absent if had.is_some() => {
                entries.remove(&key);
            }
            FreeNow::Bytes(bytes) if had.as_ref() != Some(&Digest::of(&bytes)) => {
                let size = bytes.len() as u64;
                let sha256 = store.objects().put(&bytes)?;
                entries.insert(
                    key,
                    EntryOp::Put {
                        sha256,
                        mode: 0o644,
                        size,
                    },
                );
            }
            _ => continue,
        }
        adopted.push(path.clone());
    }
    if adopted.is_empty() {
        return Ok(None);
    }
    let generation = store.next_id()?;
    let manifest = Manifest {
        generation,
        factory_digest: base.factory_digest.clone(),
        entries: entries
            .into_iter()
            .map(|((domain, path), op)| Entry { domain, path, op })
            .collect(),
    };
    let meta = Meta {
        generation,
        parent: Some(previous),
        created_at: now,
        source: Source::Drift {},
        proposer: "harness".into(),
        session: None,
        tainted,
        classification: None,
        title: adopt_title(&adopted),
        verify: None,
        factory_conflicts: Vec::new(),
        marked_good_at: None,
    };
    // The journal stays until the caller records the activation and calls
    // [`super::acknowledge`] with `applied.change`, as after an apply; its
    // directory goes with it.
    let applied = finish(
        &Current {
            store,
            lock: &lock,
            layout,
            generation: previous,
            manifest: &base,
        },
        &ChangeId::new(),
        &manifest,
        &meta,
        &[],
        // Adopted drift is LISA content only: packages.toml is unchanged.
        Packages::Leave,
    )?;
    Ok(Some(Adopted {
        applied,
        paths: adopted,
    }))
}

/// Free content that can be adopted as it is now.
enum FreeNow {
    Absent,
    Bytes(Vec<u8>),
}

/// `None` for anything but absence or a plain file of its own within the
/// limit: the scan reports that as protected drift, or skips it.
fn free_content(root: &Path, path: &str) -> Option<FreeNow> {
    match lisa::parent(root, path).ok()? {
        Parent::Missing => Some(FreeNow::Absent),
        Parent::Blocked => None,
        Parent::Open(dir, name) => match lisa::read_at(&dir, &name, path, FILE_LIMIT).ok()? {
            Content::Bytes(_, bytes) => Some(FreeNow::Bytes(bytes)),
            Content::Not(Node::Absent) => Some(FreeNow::Absent),
            Content::TooLarge(_) | Content::Not(_) => None,
        },
    }
}

fn adopt_title(paths: &[String]) -> String {
    let slugs: Vec<&str> = paths
        .iter()
        .map(|p| p.split('/').nth(1).unwrap_or(p))
        .collect();
    let shown = if slugs.len() > 3 {
        format!("{} and {} more", slugs[..3].join(", "), slugs.len() - 3)
    } else {
        slugs.join(", ")
    };
    format!("adopt LISA's edits to skill text: {shown}")
}

/// Put the current generation's content back at `paths` (from
/// [`Drift::protected`]), at once. Each path is looked at again under the
/// lock and handled only if it still differs:
/// - a file is replaced by the generation's (a rename in its directory) or
///   removed; a symbolic link is replaced or removed itself, never what it
///   names; a file with a second name likewise, without being read;
/// - a directory where a file belongs, and anything where a directory
///   belongs, is removed whole, then the generation's files there are
///   written again;
/// - a path below a directory that is a link is left to that directory's
///   own entry.
///
/// Free skill text that is a plain file of its own is not touched here:
/// it is [`adopt`]'s.
///
/// # Errors
/// A path is not one a revert may touch (immutable, Ring 0, denied,
/// untracked, `skills/` or `plugins/` themselves: nothing is done then);
/// an apply's journal is pending; the store cannot be read. A path that
/// cannot be put back is listed in [`Reverts::failed`] and the others go
/// on.
pub fn revert(
    store: &GenerationStore,
    layout: &ApplyLayout,
    paths: &[String],
) -> Result<Reverts, ApplyError> {
    for path in paths {
        lisa::check_revertable(path)?;
    }
    let _lock = store.lock()?;
    unfinished(layout)?;
    let manifest = store.manifest(current(store)?)?;
    let want = tracked(&manifest);
    let mut job = Revert {
        store,
        layout,
        want: &want,
        uid: rustix::process::geteuid().as_raw(),
        budget: MAX_TOTAL_BYTES as u64,
    };
    let mut out = Reverts::default();
    for path in paths.iter().collect::<BTreeSet<_>>() {
        match job.one(path) {
            Ok(Some(reverted)) => out.reverted.push(reverted),
            Ok(None) => {}
            Err(err) => out.failed.push((path.clone(), err)),
        }
    }
    Ok(out)
}

struct Revert<'a> {
    store: &'a GenerationStore,
    layout: &'a ApplyLayout,
    want: &'a BTreeMap<String, Want>,
    uid: u32,
    /// Content still to be kept for the pending change, in bytes.
    budget: u64,
}

impl Revert<'_> {
    fn one(&mut self, path: &str) -> Result<Option<Reverted>, ApplyError> {
        let root = &self.layout.lisa_home;
        let class = classify(Path::new(path)).map_err(|err| LisaError::Unsafe {
            path: path.to_owned(),
            why: err.to_string(),
        })?;
        let here = self.want.get(path);
        let under = below(self.want, path);
        let dir_only = class.category == Category::Structural || !under.is_empty();
        let free = class.category == Category::Free;
        let (dir, name) = match lisa::parent(root, path)? {
            // The directory that is not one is an entry of its own.
            Parent::Blocked => return Ok(None),
            Parent::Missing => {
                if dir_only || free || here.is_none() {
                    return Ok(None);
                }
                self.put_back(path, here, &under)?;
                return Ok(Some(Reverted {
                    path: path.to_owned(),
                    found: Found::Absent,
                    restored: true,
                    metadata_only: false,
                }));
            }
            Parent::Open(dir, name) => (dir, name),
        };
        let mut same = false;
        let found = match (dir_only, lisa::stat_at(&dir, &name, path)?) {
            // A deleted directory's files are entries of their own, and a
            // deletion of skill text is adopted.
            (true, Node::Absent | Node::Directory) => return Ok(None),
            (false, Node::Absent) if free || here.is_none() => return Ok(None),
            (false, Node::Absent) => Found::Absent,
            (false, Node::File(stat))
                if stat.links == 1 && (free || holds(self.uid, &dir, &name, path, stat, here)) =>
            {
                return Ok(None);
            }
            (_, Node::File(_)) => {
                let (found, digest) = self.capture(&dir, &name, path)?;
                same = !dir_only && digest.is_some() && digest == here.map(|w| w.sha256.clone());
                found
            }
            (_, Node::Link) => Found::Link {
                target: lisa::link_target(&dir, &name),
            },
            (_, Node::Directory) => Found::Directory,
            (_, Node::Other) => Found::Other,
        };
        drop(dir);
        // A file or link on a file's path is replaced by the rename that
        // puts the content back, or unlinked; the rest goes whole first.
        if dir_only || found == Found::Directory {
            lisa::remove_any(root, path)?;
        }
        self.put_back(path, if dir_only { None } else { here }, &under)?;
        Ok(Some(Reverted {
            path: path.to_owned(),
            found,
            restored: if dir_only {
                !under.is_empty()
            } else {
                here.is_some()
            },
            metadata_only: same,
        }))
    }

    /// What a file held, kept within the budget; and its digest, when read
    /// (never through a second name).
    fn capture(
        &mut self,
        dir: &OwnedFd,
        name: &str,
        path: &str,
    ) -> Result<(Found, Option<Digest>), ApplyError> {
        let file = |stat: FileStat, content| Found::File {
            mode: stat.mode,
            size: stat.size,
            links: stat.links,
            content,
        };
        Ok(match lisa::read_at(dir, name, path, FILE_LIMIT)? {
            Content::Bytes(stat, bytes) => {
                let digest = Digest::of(&bytes);
                let size = bytes.len() as u64;
                let kept = (size <= self.budget).then(|| {
                    self.budget -= size;
                    bytes
                });
                (file(stat, kept), Some(digest))
            }
            // Over the limit, or a second name meanwhile: not read.
            Content::TooLarge(stat) | Content::Not(Node::File(stat)) => (file(stat, None), None),
            Content::Not(Node::Link) => (
                Found::Link {
                    target: lisa::link_target(dir, name),
                },
                None,
            ),
            Content::Not(Node::Directory) => (Found::Directory, None),
            Content::Not(Node::Other) => (Found::Other, None),
            Content::Not(Node::Absent) => (Found::Absent, None),
        })
    }

    /// Write the generation's file at `path` (or remove what is there when
    /// it has none), or its files below `path`.
    fn put_back(
        &self,
        path: &str,
        here: Option<&Want>,
        under: &[(&String, &Want)],
    ) -> Result<(), ApplyError> {
        let content = |want: &Want| -> Result<Option<(u32, Vec<u8>)>, ApplyError> {
            Ok(Some((want.mode, self.store.objects().get(&want.sha256)?)))
        };
        let mut targets = Vec::new();
        if under.is_empty() {
            targets.push((path.to_owned(), here.map(content).transpose()?.flatten()));
        }
        for (below, want) in under {
            targets.push(((*below).clone(), content(want)?));
        }
        // `skills/<slug>` itself is no file: nothing to write there.
        targets.retain(|(p, want)| {
            want.is_some()
                || classify(Path::new(p))
                    .is_ok_and(|c| matches!(c.category, Category::Protected | Category::Free))
        });
        lisa::align(&self.layout.lisa_home, self.layout.groups, &targets)?;
        Ok(())
    }
}

/// Materialize the current generation again if its view is damaged (§4.9:
/// at once), and switch the `harness` link to it. The damaged copy is
/// removed. Returns whether a repair was needed.
///
/// # Errors
/// The store or the view cannot be read or written.
pub fn repair_view(store: &GenerationStore, layout: &ApplyLayout) -> Result<bool, ApplyError> {
    let lock = store.lock()?;
    let generation = current(store)?;
    if crate::view::damage(store, &layout.view, generation)?.is_none() {
        return Ok(false);
    }
    crate::view::rematerialize(store, &lock, &layout.view, generation)?;
    Ok(true)
}
