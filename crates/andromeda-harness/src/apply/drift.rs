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
//!   `drift.reverted`. What T11 refuses (`tool.js`, `approved.json`, a
//!   refused name) and what is under `skills/andromeda-*` without being
//!   the factory's go the same way, removed, with nothing to propose (T11
//!   §4.12, P4: LISA never loads what was planted);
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
//! The generation's absence of a kept root file (`mcp.json`,
//! `channels.json`, `heartbeat.json`) is T11's placeholder there, which
//! always exists; the factory's system skills are expected under
//! `skills/andromeda-*` as P3 writes them.
//!
//! What the scan leaves alone: untracked paths (`memory/`, `soul/`,
//! `sessions/` and the rest of LISA's own state) and the Ring 0 paths only
//! the kernel can write (`.home/`, `config.env`, `plugins/andromeda/**`;
//! T11's P2 and P3 put them right at each start). Not looked at, not
//! reported.
//!
//! The scan is bounded: it looks at the five root entries T11 tracks, at
//! most [`lisa::MAX_SCAN_ENTRIES`] entries below them on top of the
//! generation's files, and reads only what may equal the generation.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fmt;
use std::os::fd::OwnedFd;
use std::path::Path;

use andromeda_core::{ChangeId, GenerationId};
use andromeda_lisa::layout::{Category, SYSTEM_SKILL_PREFIX, classify};
use andromeda_lisa::prepare::PLACEHOLDERS;
use chrono::{DateTime, Utc};

use super::lisa::{self, Content, FileStat, LisaError, Node, Parent};
use super::{Applied, ApplyError, ApplyLayout, Current, Packages, finish, io_at};
use crate::change::{MAX_FILE_BYTES, MAX_OPERATIONS, MAX_TOTAL_BYTES, WireOp, encode_base64};
use crate::store::{
    Digest, Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source, StoreError,
};
use crate::view::ViewDamage;

/// Skill text over this size is not adopted but reverted, as protected
/// content; the same limit as one file of a change.
const FILE_LIMIT: u64 = MAX_FILE_BYTES as u64;

/// The root entries T11 tracks: the scan looks at nothing else there.
const ROOT: [&str; 5] = [
    "channels.json",
    "heartbeat.json",
    "mcp.json",
    "plugins",
    "skills",
];

/// Why what is under `skills/andromeda-*` may not stay there.
const NOT_FACTORY: &str = "only the factory's system skills may be under skills/andromeda-*";

/// What one scan found against the current generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drift {
    pub generation: GenerationId,
    /// Skill text that differs, is new or was deleted: for [`adopt`].
    pub free: Vec<String>,
    /// For [`revert`]: protected content that differs, is new or was
    /// deleted, or holds a file of the kernel's with the wrong owner or
    /// mode; skill text over 2 MiB; what T11 refuses and what is under
    /// `skills/andromeda-*` without being the factory's; and any tracked
    /// path, free ones too, holding a link, a file with a second name, a
    /// special file, a directory where a file belongs, something else
    /// where a directory belongs, or a directory the kernel cannot list
    /// (closed to it, or with more than [`lisa::MAX_SCAN_ENTRIES`]
    /// entries). Such a directory is reported itself, not what is below
    /// it.
    pub protected: Vec<String>,
    /// The materialized view, when it is not the generation's.
    pub view: Option<ViewDamage>,
    /// Names that are not UTF-8, shown lossily: no path T11 classifies,
    /// and LISA (Node) cannot open them by name. For the audit.
    pub unnamed: Vec<String>,
    /// Those of them in `skills/` or anywhere below it, by their bytes, for
    /// [`remove_unnamed`]: they only take the scan's budget, and no
    /// generation path is one (#250 re-review; deeper ones too: `lisa`
    /// can rename a kernel directory and make its own in its place).
    pub unnamed_entries: Vec<UnnamedEntry>,
    /// Where the scan's budget ([`lisa::MAX_SCAN_ENTRIES`] entries on top
    /// of the generation's files) ran out: `skills/`, `plugins/`, or a
    /// directory below them. What lies past it was not looked at, and
    /// nothing there counts as deleted. What was reported is acted on as
    /// usual, so the next scans get further: a truncated scan also reports
    /// every empty `skills/<slug>` the generation has nothing in, which
    /// otherwise only use up the budget (#250 re-review). While a scan is
    /// truncated, `lisa` does not start (P4) and the running daemon
    /// escalates: what was not looked at may be a planted `tool.js`.
    pub truncated: Vec<String>,
}

/// A name that is not UTF-8, in `skills/` or a directory below it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnnamedEntry {
    /// `skills`, or a directory below it.
    pub parent: String,
    /// The name's bytes.
    pub name: Vec<u8>,
}

impl Drift {
    /// Nothing to adopt, revert or repair, and nothing left unseen: a
    /// truncated scan is never empty (#250 re-review: taken for clean, it
    /// would hide what it did not look at, ADR 0007).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.free.is_empty()
            && self.protected.is_empty()
            && self.view.is_none()
            && self.unnamed_entries.is_empty()
            && self.truncated.is_empty()
    }

    /// The scan looked at everything it tracks (`truncated` is empty).
    /// P4 starts `lisa` only after such a scan (§4.9).
    #[must_use]
    pub fn looked_at_everything(&self) -> bool {
        self.truncated.is_empty()
    }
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
#[derive(Clone, PartialEq, Eq)]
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

/// Content `lisa` planted is never printed: only its size.
impl fmt::Debug for Found {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::File {
                mode,
                size,
                links,
                content,
            } => f
                .debug_struct("File")
                .field("mode", &format_args!("{mode:o}"))
                .field("size", size)
                .field("links", links)
                .field("read", &content.as_ref().map(Vec::len))
                .finish(),
            Self::Link { target } => f.debug_struct("Link").field("target", target).finish(),
            Self::Directory => f.write_str("Directory"),
            Self::Other => f.write_str("Other"),
        }
    }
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
    /// Why nothing found here may stay: T11's reason for a path it
    /// refuses, or that only the factory ships system skills. `None` for
    /// generation content.
    pub reason: Option<&'static str>,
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
        if self.metadata_only || self.reason.is_some() {
            return None;
        }
        crate::change::classify_path(Domain::Lisa, &self.path).ok()?;
        let placeholder = lisa::placeholder(&self.path);
        match &self.found {
            // A kept root file holding its placeholder is one deleted.
            Found::Absent => Some(WireOp::Delete {
                domain: Domain::Lisa,
                path: self.path.clone(),
            }),
            Found::File {
                content: Some(bytes),
                ..
            } if placeholder == Some(bytes.as_slice()) => Some(WireOp::Delete {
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

/// A file expected on disk: a LISA-domain put of the generation that T11
/// counts as generation content (the LISA domain has no factory layer of
/// tracked files, so the overlay is all of it), a kept root file's
/// placeholder, or a file of the factory's system skills.
#[derive(Debug, Clone)]
struct Want {
    sha256: Digest,
    mode: u32,
    size: u64,
    /// Content not in the object store: a placeholder or a factory file.
    inline: Option<Vec<u8>>,
    /// The generation has no file here: finding the placeholder, or
    /// nothing, leaves nothing to propose.
    placeholder: bool,
}

impl Want {
    fn inline(bytes: &[u8], placeholder: bool) -> Self {
        Self {
            sha256: Digest::of(bytes),
            mode: 0o644,
            size: bytes.len() as u64,
            inline: Some(bytes.to_vec()),
            placeholder,
        }
    }
}

/// The paths of `LISA_HOME` that `manifest` tracks, as [`tracked`] sees
/// them (rescue, F07 §3.8).
pub(super) fn tracked_paths(
    manifest: &Manifest,
    factory_lisa: &Path,
) -> Result<Vec<String>, ApplyError> {
    Ok(tracked(manifest, &system_skills(factory_lisa)?)
        .into_keys()
        .collect())
}

fn tracked(manifest: &Manifest, system: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Want> {
    let mut want: BTreeMap<String, Want> = manifest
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
                    inline: None,
                    placeholder: false,
                },
            )),
            EntryOp::Whiteout => None,
        })
        .collect();
    for (path, text) in PLACEHOLDERS {
        want.entry(path.to_owned())
            .or_insert_with(|| Want::inline(text.as_bytes(), true));
    }
    for (path, bytes) in system {
        want.insert(path.clone(), Want::inline(bytes, false));
    }
    want
}

/// The factory's system skills (T11 §4.4.5: `system-skills/andromeda-*/`
/// in the LISA plugin's factory directory, read-only and the kernel's),
/// by the paths P3 gives them under `skills/`. A missing directory is a
/// broken install, never "no system skills": the scan, a revert and the
/// rescue's tracked paths all refuse ([`ApplyError::SystemSkillsMissing`])
/// rather than delete what P3 wrote (#370 review).
fn system_skills(factory_lisa: &Path) -> Result<BTreeMap<String, Vec<u8>>, ApplyError> {
    let mut out = BTreeMap::new();
    let top = factory_lisa.join("system-skills");
    let entries = match std::fs::read_dir(&top) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ApplyError::SystemSkillsMissing(top));
        }
        other => other.map_err(io_at(&top))?,
    };
    for entry in entries {
        let entry = entry.map_err(io_at(&top))?;
        let kind = entry.file_type().map_err(io_at(&top))?;
        if let Some(name) = entry.file_name().to_str()
            && name.starts_with(SYSTEM_SKILL_PREFIX)
            && kind.is_dir()
        {
            collect_factory(&entry.path(), &format!("skills/{name}"), &mut out, 0)?;
        }
    }
    Ok(out)
}

fn collect_factory(
    dir: &Path,
    prefix: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
    depth: usize,
) -> Result<(), ApplyError> {
    if depth >= lisa::MAX_DEPTH {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir).map_err(io_at(dir))? {
        let entry = entry.map_err(io_at(dir))?;
        let kind = entry.file_type().map_err(io_at(dir))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let path = format!("{prefix}/{name}");
        if kind.is_dir() {
            collect_factory(&entry.path(), &path, out, depth + 1)?;
        } else if kind.is_file() {
            let file = entry.path();
            out.insert(path, std::fs::read(&file).map_err(io_at(&file))?);
        }
    }
    Ok(())
}

/// Whether `path` is under the Ring 0 skill prefix without being the
/// factory's, file or directory.
fn not_factory(want: &BTreeMap<String, Want>, path: &str) -> bool {
    lisa::system_skill(path) && !want.contains_key(path) && below(want, path).is_empty()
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

/// [`unfinished`], except for the journal of the activation that made
/// `current` current and waits only for its verification: phase
/// `Switched` (written after step 7, its LISA domain aligned in step 6)
/// with `to` current, so the tracked content is `current`'s. The scan and
/// the reverts may run then (item 45, T08 §4.8: verification releases the
/// store's lock while a restarted `lisa`'s preflight runs P4); adoption and
/// the view's repair never do (they keep [`unfinished`]). Any other journal
/// (a crash before the switch, or before `Switched` was written) still asks
/// for recovery first.
fn unsettled(store: &GenerationStore, layout: &ApplyLayout) -> Result<(), ApplyError> {
    let pending = super::journal::pending(&layout.changes).map_err(|e| ApplyError::Io {
        path: layout.changes.clone(),
        source: e,
    })?;
    match pending.as_slice() {
        [] => Ok(()),
        [(_, j)]
            if j.phase == super::journal::Phase::Switched
                && store.pointers()?.current == Some(j.to) =>
        {
            Ok(())
        }
        _ => unfinished(layout),
    }
}

/// Compare the tracked content on disk, and the view, with the current
/// generation. Holds the store's lock (an apply is never seen half done)
/// and writes nothing.
///
/// # Errors
/// An apply's journal is pending, other than the one of the activation
/// that made `current` current and awaits its verification
/// (`RecoveryPending`: call [`super::recover`]); the store, the view or
/// `LISA_HOME` cannot be read;
/// `skills/` or `plugins/` is not a directory (`lisa_tree_unsafe`: T04's
/// preflight keeps them).
pub fn scan(store: &GenerationStore, layout: &ApplyLayout) -> Result<Drift, ApplyError> {
    let _lock = store.lock()?;
    unsettled(store, layout)?;
    let generation = current(store)?;
    let manifest = store.manifest(generation)?;
    let want = tracked(&manifest, &system_skills(&layout.view.factory_lisa)?);
    let mut walker = Walker {
        want: &want,
        uid: rustix::process::geteuid().as_raw(),
        budget: lisa::MAX_SCAN_ENTRIES + want.len(),
        free: BTreeSet::new(),
        protected: BTreeSet::new(),
        unnamed: Vec::new(),
        unnamed_entries: Vec::new(),
        truncated: Vec::new(),
        seen: BTreeSet::new(),
        whole: Vec::new(),
        empty_skills: Vec::new(),
    };
    let root = lisa::open_root(&layout.lisa_home)?;
    for name in ROOT {
        walker.visit(&root, name, name, 1)?;
    }
    let report = walker.finish();
    let view = crate::view::damage(store, &layout.view, generation)?;
    Ok(Drift {
        generation,
        free: report.free,
        protected: report.protected,
        view,
        unnamed: report.unnamed,
        unnamed_entries: report.unnamed_entries,
        truncated: report.truncated,
    })
}

/// What a walk found, for [`Drift`].
struct Walked {
    free: Vec<String>,
    protected: Vec<String>,
    unnamed: Vec<String>,
    unnamed_entries: Vec<UnnamedEntry>,
    truncated: Vec<String>,
}

struct Walker<'a> {
    want: &'a BTreeMap<String, Want>,
    /// The kernel's uid: the owner of every protected file it writes.
    uid: u32,
    /// Directory entries the scan may still look at.
    budget: usize,
    free: BTreeSet<String>,
    protected: BTreeSet<String>,
    unnamed: Vec<String>,
    unnamed_entries: Vec<UnnamedEntry>,
    truncated: Vec<String>,
    /// Tracked files found on disk.
    seen: BTreeSet<String>,
    /// Paths accounted for with all below them: reported whole, or past
    /// the budget.
    whole: Vec<String>,
    /// Empty `skills/<slug>` with nothing of the generation's below:
    /// reported when the scan is truncated.
    empty_skills: Vec<String>,
}

impl Walker<'_> {
    fn children(&mut self, dir: &OwnedFd, path: &str, depth: usize) -> Result<(), LisaError> {
        let unknown_skill = depth == 2
            && path.starts_with("skills/")
            && !lisa::system_skill(path)
            && below(self.want, path).is_empty();
        // Below `skills/` and `plugins/`, a directory is listed up to the
        // maximum whatever is left of the budget, so one with too many
        // entries is replaced whole by itself (#250 re-review: a budget
        // used up by empty directories turned a huge one into a truncation,
        // and hid what came after it). Past the budget, only whether it is
        // empty is looked at.
        let limit = match (depth >= 2, self.budget) {
            (true, 0) => 1,
            (true, _) => lisa::MAX_SCAN_ENTRIES,
            (false, budget) => lisa::MAX_SCAN_ENTRIES.min(budget),
        };
        let (mut names, more) = match lisa::names(dir, path, limit) {
            Ok(listed) => listed,
            // `skills/` or `plugins/` themselves: T04's preflight keeps
            // them.
            Err(err) if depth <= 1 => return Err(err),
            // A directory `lisa` closed to the kernel would hide what is
            // below it for good: it is replaced whole.
            Err(_) => {
                self.report_whole(path);
                return Ok(());
            }
        };
        if depth >= 2 && self.budget == 0 {
            if names.is_empty() && !more && unknown_skill {
                self.empty_skills.push(path.to_owned());
            } else {
                self.truncated.push(path.to_owned());
                self.whole.push(path.to_owned());
            }
            return Ok(());
        }
        if more && depth >= 2 {
            // No skill has that many entries: it is replaced whole. The
            // listing counts against the budget all the same, so many of
            // them cost no more than one scan's worth.
            self.budget = self.budget.saturating_sub(names.len());
            self.report_whole(path);
            return Ok(());
        }
        if more || names.len() > self.budget {
            // The budget ran out: what was listed within it is looked at,
            // the rest not, and nothing below counts as deleted.
            names.truncate(self.budget);
            self.truncated.push(path.to_owned());
            self.whole.push(path.to_owned());
        }
        self.budget -= names.len();
        if names.is_empty() && unknown_skill {
            self.empty_skills.push(path.to_owned());
        }
        for name in names {
            match name {
                Ok(name) => self.visit(dir, &format!("{path}/{name}"), &name, depth + 1)?,
                // Not UTF-8: no path T11 tracks, and none LISA can open.
                Err(raw) => {
                    self.unnamed
                        .push(format!("{path}/{}", raw.to_string_lossy()));
                    if path == "skills" || path.starts_with("skills/") {
                        self.unnamed_entries.push(UnnamedEntry {
                            parent: path.to_owned(),
                            name: raw.into_bytes(),
                        });
                    }
                }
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
            // LISA's own state, and Ring 0 only the kernel can write (T11's
            // P2 and P3 put it right at each start).
            Category::Ring0Fixed | Category::Untracked => return Ok(()),
            Category::Immutable if !lisa::system_skill(path) => return Ok(()),
            // Refused by T11, or under the system skill prefix without
            // being the factory's: removed whole, never read.
            Category::Denied => {
                self.foreign(dir, name, path);
                return Ok(());
            }
            Category::Immutable if not_factory(self.want, path) => {
                self.foreign(dir, name, path);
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
            Category::Structural | Category::Protected | Category::Free | Category::Immutable => {}
        }
        let Ok(node) = lisa::stat_at(dir, name, path) else {
            self.report_whole(path);
            return Ok(());
        };
        // T11 gives no directory mode where only a file belongs (the root
        // files, `SKILL.md`).
        let file_only =
            class.ownership.is_some_and(|o| o.dir_mode.is_none()) || self.want.contains_key(path);
        let dir_only = class.category == Category::Structural || !below(self.want, path).is_empty();
        match node {
            Node::Absent => {}
            Node::Directory if file_only || depth >= lisa::MAX_DEPTH => self.report_whole(path),
            // Below a skill's directory, a directory with nothing of the
            // generation in it holds only drift: reported whole, not looked
            // into (#250 re-review: empty ones took the budget, unreported).
            Node::Directory
                if depth >= 3
                    && path.starts_with("skills/")
                    && !lisa::system_skill(path)
                    && below(self.want, path).is_empty() =>
            {
                self.report_whole(path);
            }
            Node::Directory => match lisa::open_dir_at(dir, name, path) {
                Ok(Some(sub)) => self.children(&sub, path, depth)?,
                Ok(None) => {}
                // Replaced by a link since it was seen, or closed to the
                // kernel.
                Err(_) => self.report_whole(path),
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
        // Skill text: a plain file of its own within the limit is free,
        // anything else protected. Only what may equal the generation's
        // is read: new text, or text of another size, differs.
        if stat.links != 1 || stat.size > FILE_LIMIT {
            self.protected.insert(path.to_owned());
            return;
        }
        let Some(want) = want.filter(|w| w.size == stat.size) else {
            self.free.insert(path.to_owned());
            return;
        };
        match lisa::read_at(dir, name, path, want.size) {
            Ok(Content::Bytes(_, bytes)) => {
                if Digest::of(&bytes) != want.sha256 {
                    self.free.insert(path.to_owned());
                }
            }
            // Grown since it was seen.
            Ok(Content::TooLarge(_)) => {
                self.free.insert(path.to_owned());
            }
            // A second name, or replaced since it was seen.
            Ok(Content::Not(_)) => {
                self.protected.insert(path.to_owned());
            }
            // Closed to the kernel: replaced.
            Err(_) => self.report_whole(path),
        }
    }

    /// Whatever is at `path`, even what cannot be looked at, is reported
    /// whole: [`revert`] removes it.
    fn foreign(&mut self, dir: &OwnedFd, name: &str, path: &str) {
        if !matches!(lisa::stat_at(dir, name, path), Ok(Node::Absent)) {
            self.report_whole(path);
        }
    }

    fn report_whole(&mut self, path: &str) {
        self.protected.insert(path.to_owned());
        self.whole.push(path.to_owned());
    }

    fn accounted(&self, path: &str) -> bool {
        self.seen.contains(path)
            || self.whole.iter().any(|w| {
                path.strip_prefix(w.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
    }

    /// The generation's files not found: deleted. A truncated scan reports
    /// the empty skill directories it saw too.
    fn finish(mut self) -> Walked {
        if !self.truncated.is_empty() {
            for path in std::mem::take(&mut self.empty_skills) {
                self.report_whole(&path);
            }
        }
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
        Walked {
            free: self.free.into_iter().collect(),
            protected: self.protected.into_iter().collect(),
            unnamed: self.unnamed,
            unnamed_entries: self.unnamed_entries,
            truncated: self.truncated,
        }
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
/// source `drift`, proposer `harness`. `tainted` is the daemon's: whether
/// any harness session was tainted at any time since the last scan that
/// found no free drift (§4.9: a write cannot be traced to a session, and
/// one that wrote and ended within the 10 s of coalescing still counts).
/// Each path is read again under the lock; only a plain file of its own,
/// reached through plain directories, of at most 2 MiB, or its absence,
/// is taken in, with mode 0644. A path that no longer differs, or that
/// holds anything else, is left to the next scan, and so is what goes past
/// the limits of one change ([`MAX_OPERATIONS`] paths, 8 MiB). The LISA
/// side already holds the content: nothing is written there, nothing is
/// restarted or verified.
///
/// The checks of a change (T08-6) do not run: skill text is free content
/// (T11), not executable, and taken in as LISA wrote it, an embedded secret
/// included (V7); the review flag is what puts it before a human.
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
    let mut total = 0_u64;
    for path in paths.iter().collect::<BTreeSet<_>>() {
        if adopted.len() == MAX_OPERATIONS {
            break;
        }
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
                if total + size > MAX_TOTAL_BYTES as u64 {
                    continue;
                }
                total += size;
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
            damaged: false,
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
///   names; a file with a second name likewise, without being read. A kept
///   root file the generation has not gets its placeholder back;
/// - a directory where a file belongs, anything where a directory belongs,
///   and a directory the kernel cannot list, is removed whole, then the
///   generation's files there are written again;
/// - what T11 refuses, and what is under `skills/andromeda-*` without
///   being the factory's, is removed whole without being read
///   ([`Reverted::reason`] says why); a factory system skill file is put
///   back as the factory has it;
/// - a path below a directory that is a link is left to that directory's
///   own entry.
///
/// Free skill text that is a readable plain file of its own of at most
/// 2 MiB is not touched here: it is [`adopt`]'s.
///
/// What fails is listed in [`Reverts::failed`] and the others go on. A
/// failure here is what `lisa` keeps the kernel from: a directory it
/// closed to the kernel, say. The daemon escalates it (§4.9): at a start
/// (T11 P4) LISA does not start; while it runs, the operator is alerted.
///
/// # Errors
/// A path is not one a revert may touch (`plugins/andromeda/**`, a Ring 0
/// fixed path, an untracked one, `skills/` or `plugins/` themselves:
/// nothing is done then); an apply's journal is pending; the store or the
/// factory cannot be read.
pub fn revert(
    store: &GenerationStore,
    layout: &ApplyLayout,
    paths: &[String],
) -> Result<Reverts, ApplyError> {
    for path in paths {
        lisa::check_revertable(path)?;
    }
    let _lock = store.lock()?;
    unsettled(store, layout)?;
    let manifest = store.manifest(current(store)?)?;
    let want = tracked(&manifest, &system_skills(&layout.view.factory_lisa)?);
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

/// Remove the names that are not UTF-8 a scan found in `skills/` or below
/// it ([`Drift::unnamed_entries`]), by their bytes, never
/// following a link (#250 re-review: nothing removed them, and enough of
/// them truncated every scan). Each goes whole; one that cannot is in
/// `failed`, for the daemon to escalate like any revert.
///
/// # Errors
/// An apply's journal is pending, or the store cannot be read.
pub fn remove_unnamed(
    store: &GenerationStore,
    layout: &ApplyLayout,
    entries: &[UnnamedEntry],
) -> Result<Reverts, ApplyError> {
    let _lock = store.lock()?;
    unsettled(store, layout)?;
    let mut out = Reverts::default();
    for entry in entries {
        let shown = format!("{}/{}", entry.parent, String::from_utf8_lossy(&entry.name));
        let removed = CString::new(entry.name.clone())
            .map_err(|_| LisaError::Unsafe {
                path: shown.clone(),
                why: "has a NUL byte".into(),
            })
            .and_then(|name| lisa::remove_raw(&layout.lisa_home, &entry.parent, &name));
        match removed {
            Ok(true) => out.reverted.push(Reverted {
                path: shown,
                found: Found::Other,
                restored: false,
                metadata_only: false,
                reason: Some(NOT_UTF8),
            }),
            Ok(false) => {}
            Err(err) => out.failed.push((shown, err.into())),
        }
    }
    Ok(out)
}

/// Remove an empty `skills/<slug>` only while it is still empty.
fn empty_skill(
    dir: &rustix::fd::OwnedFd,
    name: &str,
    path: &str,
) -> Result<Option<Reverted>, ApplyError> {
    if !lisa::remove_empty_dir(dir, name, path)? {
        return Ok(None);
    }
    Ok(Some(Reverted {
        path: path.to_owned(),
        found: Found::Directory,
        restored: false,
        metadata_only: false,
        reason: None,
    }))
}

/// Why a name that is not UTF-8 goes.
const NOT_UTF8: &str = "a name that is not UTF-8: no path T11 classifies, and LISA cannot open it";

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
        let reason = match class.category {
            Category::Denied => Some(class.reason.unwrap_or("not accepted by T11")),
            _ if not_factory(self.want, path) => Some(NOT_FACTORY),
            _ => None,
        };
        if let Some(reason) = reason {
            return Self::remove_foreign(root, path, reason);
        }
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
                    metadata_only: here.is_some_and(|w| w.placeholder),
                    reason: None,
                }));
            }
            Parent::Open(dir, name) => (dir, name),
        };
        let mut same = false;
        let found = match (dir_only, lisa::stat_at(&dir, &name, path)?) {
            // A deleted directory's files are entries of their own, and so
            // are those of one the kernel can list.
            (true, Node::Absent) => return Ok(None),
            // An empty `skills/<slug>` the generation has nothing in: a
            // truncated scan reports it, and it goes (#250 re-review), by
            // a removal that fails if it is no longer empty: one with
            // something in it now is left to the next scan.
            (true, Node::Directory)
                if class.category == Category::Structural
                    && path.starts_with("skills/")
                    && under.is_empty()
                    && lisa::empty_dir(&dir, &name, path) =>
            {
                return empty_skill(&dir, &name, path);
            }
            (true, Node::Directory)
                if lisa::listable(&dir, &name, path, lisa::MAX_SCAN_ENTRIES) =>
            {
                return Ok(None);
            }
            // A deletion of skill text is adopted.
            (false, Node::Absent) if free || here.is_none() => return Ok(None),
            (false, Node::Absent) => {
                same = here.is_some_and(|w| w.placeholder);
                Found::Absent
            }
            // Skill text [`adopt`] can take in is its.
            (false, Node::File(stat))
                if free
                    && stat.links == 1
                    && stat.size <= FILE_LIMIT
                    && matches!(
                        lisa::read_at(&dir, &name, path, FILE_LIMIT),
                        Ok(Content::Bytes(..))
                    ) =>
            {
                return Ok(None);
            }
            (false, Node::File(stat))
                if !free && stat.links == 1 && holds(self.uid, &dir, &name, path, stat, here) =>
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
            reason: None,
        }))
    }

    /// What T11 refuses, or what is under `skills/andromeda-*` without
    /// being the factory's: removed whole, never read.
    fn remove_foreign(
        root: &Path,
        path: &str,
        reason: &'static str,
    ) -> Result<Option<Reverted>, ApplyError> {
        let Parent::Open(dir, name) = lisa::parent(root, path)? else {
            return Ok(None);
        };
        let found = match lisa::stat_at(&dir, &name, path)? {
            Node::Absent => return Ok(None),
            node => unread(&dir, &name, node),
        };
        drop(dir);
        lisa::remove_any(root, path)?;
        Ok(Some(Reverted {
            path: path.to_owned(),
            found,
            restored: false,
            metadata_only: false,
            reason: Some(reason),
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
            let bytes = match &want.inline {
                Some(bytes) => bytes.clone(),
                None => self.store.objects().get(&want.sha256)?,
            };
            Ok(Some((want.mode, bytes)))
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
                || lisa::system_skill(p)
                || classify(Path::new(p))
                    .is_ok_and(|c| matches!(c.category, Category::Protected | Category::Free))
        });
        lisa::restore(&self.layout.lisa_home, self.layout.groups, &targets)?;
        Ok(())
    }
}

/// What sits at a path, without reading a file.
fn unread(dir: &OwnedFd, name: &str, node: Node) -> Found {
    match node {
        Node::Absent => Found::Absent,
        Node::File(stat) => Found::File {
            mode: stat.mode,
            size: stat.size,
            links: stat.links,
            content: None,
        },
        Node::Link => Found::Link {
            target: lisa::link_target(dir, name),
        },
        Node::Directory => Found::Directory,
        Node::Other => Found::Other,
    }
}

/// Materialize the current generation again if its view is damaged (§4.9:
/// at once), and switch the `harness` link to it. The damaged copy is
/// removed. Returns whether a repair was needed.
///
/// # Errors
/// An apply's journal is pending (`RecoveryPending`: the view may be the
/// one an interrupted apply made; [`super::recover`] first); the store or
/// the view cannot be read or written.
pub fn repair_view(store: &GenerationStore, layout: &ApplyLayout) -> Result<bool, ApplyError> {
    let lock = store.lock()?;
    unfinished(layout)?;
    let generation = current(store)?;
    if crate::view::damage(store, &layout.view, generation)?.is_none() {
        return Ok(false);
    }
    crate::view::rematerialize(store, &lock, &layout.view, generation)?;
    Ok(true)
}
