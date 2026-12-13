//! `rescue factory-reset --level harness|lisa|all [--keep-workspace]`
//! (F07 §3.8, T10 §4.8; T10-17 part 2).
//!
//! - `all`, direct mode only: what F07 §3.8 lists is emptied, so the next
//!   start is a first start; the audit log, `kernel/.lock`, `VERSION` and
//!   `logs/rescue.log` (rescue's own record when the audit log refused
//!   one) stay, and the workspace too with `--keep-workspace`. The
//!   directories themselves stay (the workspace is often a mount point);
//!   what is in them goes.
//! - `harness` online is `POST /v2/generations/rollback {"to": 1}`; in
//!   direct mode, and `lisa` (direct only), they wait for T08's offline
//!   entry points (Track B), and say so.
//!
//! `all` deletes what the kernel account, LISA and the agent own alike, so
//! it runs as root, like `fix-perms`, and never by path below the roots:
//! each root is opened without following a link, every entry below it is
//! looked at (`fstatat`, no link followed) and opened relative to its
//! parent (`O_NOFOLLOW`, the inode compared), and removed with `unlinkat`
//! on that parent, so a link is removed itself, never its target. A
//! directory on another filesystem or a mount point is not entered: it is
//! listed as left ([`Mounts`]: `statx`'s `MOUNT_ROOT` on the opened
//! descriptor, else `/proc/self/mountinfo`, else "cannot tell", and left
//! too). The workspace and an overridden cache are named by the
//! configuration and found once, before anything is listed ([`place`]):
//! a directory there is used as it is; a link is read once and followed
//! only when it is the single-volume `/workspace`, root's (or the
//! caller's), in a directory of root's, and names exactly
//! `$ANDROMEDA_HOME/workspace`, which is then opened from the volume's
//! descriptor without following a link. Nothing is ever resolved by path
//! (`$ANDROMEDA_HOME` is the kernel account's: it could swap its
//! `workspace` for a link to `/etc`; #342 review). Anything else is left,
//! with why. Nothing stops the walk; anything left makes the step exit 1.
//! Its `rescue.invoked` (with the places found) is written as the kernel
//! account first, before anything is removed; removing is idempotent, so
//! running it again finishes an interrupted reset. Off Linux there is no
//! mount information to go by, so root is refused `all` there.

use std::ffi::{OsStr, OsString};
use std::io::{IsTerminal as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use andromeda_core::paths::Paths;
use andromeda_runtime::audit_offline::VolumeLock;
use chrono::Utc;
use rustix::fs::{AtFlags, Dir, FileType, Mode, fstat, openat, statat, unlinkat};
use serde_json::json;

use super::{Account, direct, failed, perms};
use crate::failure::{CliError, exit};
use crate::messages::{Msg, RescueMsg};
use crate::output::{Output, sanitize_line};

/// How deep the removal goes before it leaves the rest (a workspace can
/// be deep; one descriptor is open per level).
const MAX_DEPTH: usize = 256;

/// F07 §3.8's levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Level {
    Harness,
    Lisa,
    All,
}

impl Level {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Harness => "harness",
            Self::Lisa => "lisa",
            Self::All => "all",
        }
    }
}

/// One place `all` empties: a directory, or a file or link that goes.
struct Target {
    /// Where it is opened from: the volume root, or (for an overridden
    /// cache or the workspace) its own path.
    parent: Parent,
    name: OsString,
    /// Names kept at its top.
    keep: &'static [&'static str],
    /// The one place a link there may name (the single-volume
    /// `/workspace` → `$ANDROMEDA_HOME/workspace`); any other link is left.
    link_to: Option<&'static str>,
}

enum Parent {
    Home,
    Own(PathBuf),
}

/// What `all` empties, in order: the workspace first, `kernel/` last.
fn targets(paths: &Paths, keep_workspace: bool) -> Vec<Target> {
    let mut out = Vec::new();
    let own = |path: PathBuf, link_to: Option<&'static str>| {
        let name = path
            .file_name()
            .map(OsStr::to_os_string)
            .unwrap_or_default();
        let parent = path
            .parent()
            .map_or_else(|| PathBuf::from("/"), Path::to_path_buf);
        Target {
            parent: Parent::Own(parent),
            name,
            keep: &[],
            link_to,
        }
    };
    if !keep_workspace {
        out.push(own(paths.workspace(), Some("workspace")));
    }
    let cache = paths.cache_dir();
    if cache.parent() != Some(paths.home()) {
        out.push(own(cache, None));
    }
    let home = |name: &str, keep: &'static [&'static str]| Target {
        parent: Parent::Home,
        name: name.into(),
        keep,
        link_to: None,
    };
    out.extend([
        home("cache", &[]),
        home("lisa", &[]),
        home("logs", &["rescue.log"]),
        home("harness", &[]),
        home("harness.d", &[]),
        home("generations", &[]),
        home("kernel", &["audit", ".lock"]),
    ]);
    out
}

/// What was removed and what was left, with why.
#[derive(Default)]
struct Removal {
    removed: usize,
    left: Vec<(PathBuf, String)>,
}

impl Removal {
    fn leave(&mut self, path: &Path, why: impl Into<String>) {
        self.left.push((path.to_owned(), why.into()));
    }
}

fn dir_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Which directories are mount points, so none is entered (a bind mount of
/// a host directory on the same filesystem has the same device number).
/// On Linux: `statx`'s `MOUNT_ROOT` on the opened descriptor; where the
/// kernel does not report it (before 5.8), the mount points
/// `/proc/self/mountinfo` lists; where neither can tell, nothing is said,
/// and the directory is left (ADR 0007: unknown is not "not a mount").
struct Mounts {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "Linux only"))]
    listed: Option<std::collections::HashSet<PathBuf>>,
    /// The tests' stand-in for a kernel and a `/proc` that say nothing.
    #[cfg(test)]
    unknown: bool,
}

impl Mounts {
    fn load() -> Self {
        Self {
            listed: std::fs::read_to_string("/proc/self/mountinfo")
                .ok()
                .map(|text| text.lines().filter_map(mount_point).collect()),
            #[cfg(test)]
            unknown: false,
        }
    }

    /// Whether the directory open as `dir`, at `path`, is a mount point;
    /// `None` when that cannot be told.
    #[cfg(target_os = "linux")]
    fn is_mount(&self, dir: &OwnedFd, path: &Path) -> Option<bool> {
        use rustix::fs::{StatxAttributes, StatxFlags};
        #[cfg(test)]
        if self.unknown {
            return judged(None, None, path);
        }
        let reported = rustix::fs::statx(dir, "", AtFlags::EMPTY_PATH, StatxFlags::empty())
            .ok()
            .filter(|r| r.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT))
            .map(|r| r.stx_attributes.contains(StatxAttributes::MOUNT_ROOT));
        judged(reported, self.listed.as_ref(), path)
    }

    /// Elsewhere the device number alone (no bind mounts on macOS).
    #[cfg(not(target_os = "linux"))]
    #[allow(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the Linux version reads it and can be unsure"
    )]
    fn is_mount(&self, _: &OwnedFd, _: &Path) -> Option<bool> {
        #[cfg(test)]
        if self.unknown {
            return None;
        }
        Some(false)
    }
}

/// The kernel's answer if it gave one, else whether mountinfo lists the
/// path, else nothing (unknown, so the directory is left).
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "Linux only"))]
fn judged(
    reported: Option<bool>,
    listed: Option<&std::collections::HashSet<PathBuf>>,
    path: &Path,
) -> Option<bool> {
    reported.or_else(|| listed.map(|listed| listed.contains(path)))
}

/// A mountinfo line's mount point (its fifth field, octal escapes undone).
fn mount_point(line: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt as _;
    let field = line.split(' ').nth(4)?;
    let mut bytes = Vec::with_capacity(field.len());
    let raw = field.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 3 < raw.len() && raw[i + 1..i + 4].iter().all(u8::is_ascii_digit)
        {
            let octal = std::str::from_utf8(&raw[i + 1..i + 4]).ok()?;
            bytes.push(u8::from_str_radix(octal, 8).ok()?);
            i += 4;
        } else {
            bytes.push(raw[i]);
            i += 1;
        }
    }
    Some(PathBuf::from(OsString::from_vec(bytes)))
}

/// A device number, whatever its width on this platform.
fn dev_of(stat: &rustix::fs::Stat) -> u64 {
    #[allow(
        clippy::useless_conversion,
        reason = "st_dev's width differs by platform"
    )]
    u64::try_from(stat.st_dev).unwrap_or(u64::MAX)
}

fn names(dir: &OwnedFd) -> std::io::Result<Vec<OsString>> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut out = Vec::new();
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            out.push(OsStr::from_bytes(name).to_os_string());
        }
    }
    out.sort();
    Ok(out)
}

/// Where a walk is: the mount points known, what was done so far.
struct Walk<'a> {
    mounts: &'a Mounts,
    removal: &'a mut Removal,
}

/// Remove everything in `dir` but `keep`, never leaving its filesystem or
/// entering a mount point. Nothing stops the walk: what cannot be removed
/// is listed as left, with why, and the rest goes on.
fn empty(dir: &OwnedFd, path: &Path, keep: &[&str], walk: &mut Walk<'_>, depth: usize) {
    let dev = match fstat(dir) {
        Ok(st) => dev_of(&st),
        Err(e) => {
            return walk
                .removal
                .leave(path, format!("cannot be inspected: {e}"));
        }
    };
    let entries = match names(dir) {
        Ok(entries) => entries,
        Err(e) => return walk.removal.leave(path, format!("cannot be listed: {e}")),
    };
    for name in entries {
        if keep.iter().any(|kept| OsStr::new(kept) == name) {
            continue;
        }
        remove(dir, &name, &path.join(&name), dev, walk, depth);
    }
}

/// Remove the entry `name` of `parent`: a directory after its content, by
/// descriptor; anything else (a link among them) with `unlinkat`.
fn remove(
    parent: &OwnedFd,
    name: &OsStr,
    path: &Path,
    dev: u64,
    walk: &mut Walk<'_>,
    depth: usize,
) {
    let seen = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(seen) => seen,
        Err(rustix::io::Errno::NOENT) => return,
        Err(e) => {
            return walk
                .removal
                .leave(path, format!("cannot be inspected: {e}"));
        }
    };
    if FileType::from_raw_mode(seen.st_mode) != FileType::Directory {
        match unlinkat(parent, name, AtFlags::empty()) {
            Ok(()) => walk.removal.removed += 1,
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => walk.removal.leave(path, format!("cannot be removed: {e}")),
        }
        return;
    }
    if dev_of(&seen) != dev {
        return walk.removal.leave(path, "another filesystem");
    }
    if depth >= MAX_DEPTH {
        return walk.removal.leave(path, "nested too deep");
    }
    let child = match openat(parent, name, dir_flags(), Mode::empty()) {
        Ok(child) => child,
        Err(rustix::io::Errno::NOENT) => return,
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            return walk.removal.leave(path, "changed while it was removed");
        }
        Err(e) => return walk.removal.leave(path, format!("cannot be opened: {e}")),
    };
    match fstat(&child) {
        Ok(opened) if opened.st_dev == seen.st_dev && opened.st_ino == seen.st_ino => {}
        Ok(_) => return walk.removal.leave(path, "changed while it was removed"),
        Err(e) => {
            return walk
                .removal
                .leave(path, format!("cannot be inspected: {e}"));
        }
    }
    match walk.mounts.is_mount(&child, path) {
        Some(false) => {}
        Some(true) => return walk.removal.leave(path, "a mount point"),
        None => {
            return walk
                .removal
                .leave(path, "cannot tell whether it is a mount point");
        }
    }
    let before = walk.removal.left.len();
    empty(&child, path, &[], walk, depth + 1);
    drop(child);
    if walk.removal.left.len() > before {
        // Something inside stays, and with it this directory.
        return;
    }
    match unlinkat(parent, name, AtFlags::REMOVEDIR) {
        Ok(()) => walk.removal.removed += 1,
        Err(rustix::io::Errno::NOENT) => {}
        Err(rustix::io::Errno::BUSY) => walk.removal.leave(path, "a mount point"),
        Err(e) => walk.removal.leave(path, format!("cannot be removed: {e}")),
    }
}

/// Whether the account behind `uid` may have put a top-level link there:
/// root, or whoever runs rescue (the tests), never the kernel or agent
/// account.
fn trusted(uid: u32) -> bool {
    uid == 0 || uid == rustix::process::getuid().as_raw()
}

/// A place `all` empties, found once and held by descriptor: the entry
/// `name` in the directory open as `parent`, shown as `path`.
struct Place {
    parent: OwnedFd,
    name: OsString,
    path: PathBuf,
    keep: &'static [&'static str],
    /// In the volume: anything but a directory there goes (a link itself,
    /// never what it names). Outside it, it is left.
    in_volume: bool,
}

/// Where `target` is. `Ok(None)` when there is nothing; `Err` (why) when
/// it is not followed. Never resolves a path: a configured place's link
/// is read once ([`Target::link_to`]) and the place it may name is opened
/// from the volume's descriptor (#342 review).
fn place(
    target: &Target,
    home: &OwnedFd,
    home_path: &Path,
    shown_home: &Path,
) -> Result<Option<Place>, (PathBuf, String)> {
    let Parent::Own(dir_path) = &target.parent else {
        let parent = home
            .try_clone()
            .map_err(|e| (shown_home.join(&target.name), e.to_string()))?;
        return Ok(Some(Place {
            parent,
            name: target.name.clone(),
            path: shown_home.join(&target.name),
            keep: target.keep,
            in_volume: true,
        }));
    };
    let path = dir_path.join(&target.name);
    let left = |why: String| (path.clone(), why);
    let dir = match rustix::fs::open(dir_path, dir_flags(), Mode::empty()) {
        Ok(dir) => dir,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(left(format!("its directory cannot be opened: {e}"))),
    };
    let seen = match statat(&dir, &target.name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(seen) => seen,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(left(format!("cannot be inspected: {e}"))),
    };
    match FileType::from_raw_mode(seen.st_mode) {
        FileType::Directory => {
            return Ok(Some(Place {
                parent: dir,
                name: target.name.clone(),
                path,
                keep: target.keep,
                in_volume: false,
            }));
        }
        FileType::Symlink => {}
        _ => return Err(left("not a directory".to_owned())),
    }
    let Some(link_to) = target.link_to else {
        return Err(left("a link: not followed".to_owned()));
    };
    let held = fstat(&dir).map_err(|e| left(format!("its directory cannot be inspected: {e}")))?;
    if !trusted(seen.st_uid) || !trusted(held.st_uid) {
        return Err(left(format!(
            "a link owned by uid {} in a directory of uid {}: not followed",
            seen.st_uid, held.st_uid
        )));
    }
    let named = rustix::fs::readlinkat(&dir, &target.name, Vec::new())
        .map_err(|e| left(format!("its link cannot be read: {e}")))?;
    let expected = home_path.join(link_to);
    if Path::new(OsStr::from_bytes(named.as_bytes())) != expected {
        return Err(left(format!(
            "a link to {}: only {} is followed",
            named.to_string_lossy(),
            expected.display()
        )));
    }
    let parent = home.try_clone().map_err(|e| left(e.to_string()))?;
    Ok(Some(Place {
        parent,
        name: link_to.into(),
        path: shown_home.join(link_to),
        keep: target.keep,
        in_volume: false,
    }))
}

/// Empty one place; a missing one is nothing to do.
fn reset_place(place: &Place, walk: &mut Walk<'_>) {
    let (parent, name, path) = (&place.parent, &place.name, &place.path);
    let seen = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(seen) => seen,
        Err(rustix::io::Errno::NOENT) => return,
        Err(e) => {
            return walk
                .removal
                .leave(path, format!("cannot be inspected: {e}"));
        }
    };
    if FileType::from_raw_mode(seen.st_mode) != FileType::Directory {
        if !place.in_volume {
            // Found as a directory (or the link's one place): anything
            // else there now is not ours, a link to `/etc` included.
            return walk.removal.leave(path, "not a directory");
        }
        // In the volume: `harness` (a link to the view), a link planted
        // in place of `lisa/`, a file where a directory was. The link
        // goes, never what it points at.
        match unlinkat(parent, name, AtFlags::empty()) {
            Ok(()) => walk.removal.removed += 1,
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => walk.removal.leave(path, format!("cannot be removed: {e}")),
        }
        return;
    }
    match openat(parent, name, dir_flags(), Mode::empty()) {
        Ok(dir) => empty(&dir, path, place.keep, walk, 0),
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            walk.removal.leave(path, "changed while it was removed");
        }
        Err(e) => walk.removal.leave(path, format!("cannot be opened: {e}")),
    }
}

/// The names T08's remover parks and moves aside under (`apply/lisa.rs`):
/// `.andromeda-removing-aside-*` for a directory `lisa` closed to the
/// kernel account, `.andromeda-removing-*` for one a crash left parked.
const PARKED: &[u8] = b".andromeda-removing-";

/// What of T08's parked entries could not be removed as root.
pub(super) struct Parked {
    /// What stays, with why.
    pub(super) left: Vec<(PathBuf, String)>,
}

/// `factory-reset --level lisa`, after T08's `clear_untracked_lisa`: what
/// that could not remove as the kernel account (`lisa`'s own directories,
/// closed to it: `memory/`, `soul/`, `sessions/`, `tasks/`) it moved aside
/// in the directory that held it, which is the kernel account's. Those are
/// removed here as root by descriptor, as `all` removes: never through a
/// link, never into another filesystem or a mount point (#373 review). They
/// can only be in `LISA_HOME` itself or in `dirs` (relative to it: the
/// kernel account's directories on the way to the tracked paths), so only
/// those are listed; each is opened from `LISA_HOME`'s descriptor one
/// component at a time, without following a link.
pub(super) fn remove_parked(lisa_home: &Path, dirs: &[PathBuf]) -> Parked {
    let mounts = Mounts::load();
    let mut removal = Removal::default();
    let home = match rustix::fs::open(lisa_home, dir_flags(), Mode::empty()) {
        Ok(home) => home,
        Err(e) => {
            removal.leave(lisa_home, format!("cannot be opened: {e}"));
            return Parked { left: removal.left };
        }
    };
    let mut listed = std::collections::BTreeSet::new();
    for dir in std::iter::once(Path::new("")).chain(dirs.iter().map(PathBuf::as_path)) {
        if !listed.insert(dir.to_path_buf()) {
            continue;
        }
        let fd = match open_below(&home, dir) {
            Ok(Some(fd)) => fd,
            // Gone: nothing of T08's can be in it.
            Ok(None) => continue,
            // Anything else is not taken as absent (#373 re-review).
            Err(why) => {
                removal.leave(&lisa_home.join(dir), why);
                continue;
            }
        };
        let dev = match fstat(&fd) {
            Ok(st) => dev_of(&st),
            Err(e) => {
                removal.leave(&lisa_home.join(dir), format!("cannot be inspected: {e}"));
                continue;
            }
        };
        let entries = match names(&fd) {
            Ok(entries) => entries,
            Err(e) => {
                removal.leave(&lisa_home.join(dir), format!("cannot be listed: {e}"));
                continue;
            }
        };
        for name in entries.iter().filter(|n| n.as_bytes().starts_with(PARKED)) {
            let path = lisa_home.join(dir).join(name);
            let mut walk = Walk {
                mounts: &mounts,
                removal: &mut removal,
            };
            remove(&fd, name, &path, dev, &mut walk, 0);
        }
    }
    Parked { left: removal.left }
}

/// `dir` (relative) below `home`, each component opened from the last
/// without following a link: `None` when a component does not exist; why,
/// when it cannot be opened otherwise (a link, not a directory, closed).
fn open_below(home: &OwnedFd, dir: &Path) -> Result<Option<OwnedFd>, String> {
    let mut fd = rustix::io::dup(home).map_err(|e| format!("cannot be opened: {e}"))?;
    for component in dir.components() {
        let std::path::Component::Normal(name) = component else {
            return Err("not a plain relative path".to_owned());
        };
        fd = match openat(&fd, name, dir_flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                return Err("not a directory reached without a link".to_owned());
            }
            Err(e) => return Err(format!("cannot be opened: {e}")),
        };
    }
    Ok(Some(fd))
}

/// F07 §3.8's confirmation: `word` typed on the terminal after `prompt`;
/// without one, `--yes`.
pub(super) fn confirmed(
    output: Output,
    prompt: RescueMsg,
    word: &str,
    yes: bool,
) -> Result<bool, CliError> {
    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        return Err(failed(output, exit::CONFLICT, RescueMsg::ResetNeedsYes));
    }
    let mut stderr = std::io::stderr();
    let _ = stderr.write_all(output.render(&Msg::Rescue(prompt)).as_bytes());
    let _ = stderr.flush();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| CliError::runtime(e.to_string()))?;
    let answer = answer.trim();
    // `[y/N]` takes y or yes, either case; the reset's word is exact.
    Ok(answer == word || (word == "y" && ["y", "yes"].contains(&answer.to_lowercase().as_str())))
}

/// `rescue factory-reset` in direct mode, as root under `lock`.
pub(super) fn factory_reset(
    output: Output,
    lock: &VolumeLock,
    account: &Account,
    level: Level,
    keep_workspace: bool,
    invoked: direct::Invoked,
    yes: bool,
) -> Result<(), CliError> {
    // `harness` and `lisa` are steps on the capability store
    // (`store::run`); only `all` comes here.
    debug_assert_eq!(level, Level::All);
    // Off Linux nothing tells a mount point (a nullfs or bind mount) from a
    // directory, and root would empty a host's files through one.
    #[cfg(not(target_os = "linux"))]
    if rustix::process::geteuid().is_root() {
        return Err(failed(output, exit::RUNTIME, RescueMsg::ResetNeedsLinux));
    }
    let paths = lock.paths();
    let home_path = paths.home().to_path_buf();
    let home = rustix::fs::open(&home_path, dir_flags(), Mode::empty())
        .map_err(|e| perms::io_failed(output, &home_path, &e.into()))?;
    // Paths as mountinfo writes them.
    let shown_home = std::fs::canonicalize(&home_path).unwrap_or_else(|_| home_path.clone());
    let mut removal = Removal::default();
    let mut places = Vec::new();
    for target in &targets(paths, keep_workspace) {
        match place(target, &home, &home_path, &shown_home) {
            Ok(Some(place)) => places.push(place),
            Ok(None) => {}
            Err((path, why)) => removal.leave(&path, why),
        }
    }
    let listed: Vec<&PathBuf> = places.iter().map(|p| &p.path).collect();
    for path in &listed {
        output.line(&Msg::Rescue(RescueMsg::ResetEmpties {
            path: sanitize_line(&path.display().to_string()),
        }))?;
    }
    output.line(&Msg::Rescue(RescueMsg::ResetKeeps { keep_workspace }))?;
    // What will not be followed is said before the question, not only after.
    let located = removal.left.len();
    for (path, why) in &removal.left {
        output.line(&Msg::Rescue(RescueMsg::ResetLeft {
            path: sanitize_line(&path.display().to_string()),
            why: sanitize_line(why),
        }))?;
    }
    if !confirmed(output, RescueMsg::ResetPrompt, "factory-reset", yes)? {
        return Err(failed(output, exit::RUNTIME, RescueMsg::PermsCancelled));
    }
    // `rescue.invoked` first, as the kernel account; this thread stays
    // root for the removal.
    let delete: Vec<String> = listed.iter().map(|p| p.display().to_string()).collect();
    let mut data = direct::invoked_data_with(
        "factory_reset",
        invoked,
        &json!({"level": "all", "keep_workspace": keep_workspace, "delete": delete}),
    );
    let audited = match lock.as_owner(|| direct::append_invoked(lock, "factory_reset", &mut data)) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.to_string()),
        Err(error) => Err(error.to_string()),
    };
    if let Err(error) = audited {
        if !invoked.without_audit {
            return Err(failed(
                output,
                exit::RUNTIME,
                RescueMsg::AuditRefused {
                    error: sanitize_line(&error),
                },
            ));
        }
        let line = json!({"ts": Utc::now(), "kind": "rescue.invoked", "principal": "operator",
                          "data": data, "audit_error": error});
        let log = paths.logs_dir().join("rescue.log");
        perms::unaudited(&home, account, &format!("{line}\n"))
            .map_err(|e| perms::io_failed(output, &log, &e))?;
        output.note(&Msg::Rescue(RescueMsg::WithoutAudit {
            log: sanitize_line(&log.display().to_string()),
        }));
    }
    let mounts = Mounts::load();
    let mut walk = Walk {
        mounts: &mounts,
        removal: &mut removal,
    };
    for place in &places {
        reset_place(place, &mut walk);
    }
    for (path, why) in &removal.left[located..] {
        output.line(&Msg::Rescue(RescueMsg::ResetLeft {
            path: sanitize_line(&path.display().to_string()),
            why: sanitize_line(why),
        }))?;
    }
    let done = RescueMsg::ResetDone {
        removed: removal.removed,
        left: removal.left.len(),
    };
    if !removal.left.is_empty() {
        // The volume is not back to a first start (#342 review).
        return Err(failed(output, exit::RUNTIME, done));
    }
    output.line(&Msg::Rescue(done))?;
    output.line(&Msg::Rescue(RescueMsg::NextStep))
}

/// `rescue factory-reset --level harness` online (F07 §3.8): a new
/// generation with generation 1's content (the factory layer, no overlay),
/// through `POST /v2/generations/rollback {"to": 1}`; `[y/N]` first. The
/// other levels need andromedad stopped.
pub(super) fn online(context: &super::Context, level: Level) -> Result<(), CliError> {
    let output = context.output;
    if level != Level::Harness {
        return Err(failed(
            output,
            exit::CONFLICT,
            RescueMsg::ResetOnlineOnlyHarness {
                level: level.name().to_owned(),
            },
        ));
    }
    if !confirmed(output, RescueMsg::ResetHarnessPrompt, "y", context.yes)? {
        return Err(failed(output, exit::RUNTIME, RescueMsg::PermsCancelled));
    }
    post_rollback(context, 1, RescueMsg::ResetRollbackNotServed, |made| {
        RescueMsg::ResetHarnessDone { generation: made }
    })
}

/// `rescue rollback` online (T10 §4.8): `POST /v2/generations/rollback`
/// after `[y/N]`, andromedad verifying the generation as for any
/// activation. `--last-good` and the question read `GET /v2/generations`.
pub(super) fn online_rollback(
    context: &super::Context,
    target: super::store::Target,
) -> Result<(), CliError> {
    use crate::client::Method;
    let output = context.output;
    let client = context.client();
    let listed = match client.send(Method::Get, "/v2/generations?limit=1", None) {
        Ok(listed) => listed,
        Err(error) if error.status() == Some(404) => {
            return Err(failed(
                output,
                exit::NOT_FOUND,
                RescueMsg::RollbackNotServed,
            ));
        }
        Err(error) => return Err(CliError::from_client(&error, &client, output)),
    };
    let to = match target {
        super::store::Target::To(to) => to.get(),
        super::store::Target::LastGood => listed["good"]
            .as_u64()
            .ok_or_else(|| failed(output, exit::CONFLICT, RescueMsg::NoGood))?,
    };
    let prompt = RescueMsg::RollbackOnlinePrompt {
        current: listed["current"].as_u64(),
        to,
    };
    if !confirmed(output, prompt, "y", context.yes)? {
        return Err(failed(output, exit::RUNTIME, RescueMsg::PermsCancelled));
    }
    post_rollback(context, to, RescueMsg::RollbackNotServed, |made| {
        RescueMsg::RollbackDone { generation: made }
    })
}

/// `POST /v2/generations/rollback {"to": to}`; `done` says what came of
/// it. A 404 is told apart by its code (#373 review): T08's
/// `generation_unknown` names a target that does not exist; any other 404
/// is a daemon without the route (`not_served`). Nothing changed either way.
fn post_rollback(
    context: &super::Context,
    to: u64,
    not_served: RescueMsg,
    done: impl FnOnce(Option<u64>) -> RescueMsg,
) -> Result<(), CliError> {
    use crate::client::Method;
    let output = context.output;
    let client = context.client();
    let body = json!({"to": to});
    let not_found = |error: &crate::client::ClientError, not_served: RescueMsg| {
        let message = if error.code() == Some("generation_unknown") {
            RescueMsg::GenerationUnknown { generation: to }
        } else {
            not_served
        };
        failed(output, exit::NOT_FOUND, message)
    };
    if output.json {
        return match client.send_raw(Method::Post, "/v2/generations/rollback", Some(&body)) {
            Ok(answer) => Output::raw(&answer),
            Err(error) if error.status() == Some(404) => Err(not_found(&error, not_served)),
            Err(error) => Err(CliError::from_client(&error, &client, output)),
        };
    }
    let answer = match client.send(Method::Post, "/v2/generations/rollback", Some(&body)) {
        Ok(answer) => answer,
        Err(error) if error.status() == Some(404) => return Err(not_found(&error, not_served)),
        Err(error) => return Err(CliError::from_client(&error, &client, output)),
    };
    let made = answer["generation"]
        .as_u64()
        .or_else(|| answer["meta"]["generation"].as_u64())
        .or_else(|| answer["current"].as_u64());
    output.line(&Msg::Rescue(done(made)))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};

    use rustix::fs::Mode;

    use super::{Mounts, Removal, Walk, dir_flags, empty, judged, mount_point};

    /// mountinfo writes a space, tab, newline and backslash in a mount
    /// point as octal escapes; they are undone, so `/mnt/my code` is
    /// matched as the path it is.
    #[test]
    fn mountinfo_escapes_are_undone() {
        let line =
            |point: &str| format!("36 35 98:0 / {point} rw,noatime master:1 - ext4 /dev/root rw");
        for (written, meant) in [
            (r"/mnt/my\040code", "/mnt/my code"),
            (r"/mnt/a\011b", "/mnt/a\tb"),
            (r"/mnt/a\012b", "/mnt/a\nb"),
            (r"/mnt/a\134b", "/mnt/a\\b"),
            ("/workspace", "/workspace"),
        ] {
            assert_eq!(
                mount_point(&line(written)),
                Some(std::path::PathBuf::from(meant)),
                "{written}"
            );
        }
        assert_eq!(mount_point("36 35 98:0"), None);
    }

    /// The kernel's word first, then mountinfo; neither is "cannot tell",
    /// never "not a mount" (ADR 0007).
    #[test]
    fn a_mount_point_is_known_or_unknown_never_guessed() {
        let point = Path::new("/workspace/code");
        let listed: HashSet<PathBuf> = [point.to_path_buf()].into();
        let none = HashSet::new();
        assert_eq!(judged(Some(false), Some(&listed), point), Some(false));
        assert_eq!(judged(Some(true), Some(&none), point), Some(true));
        assert_eq!(judged(None, Some(&listed), point), Some(true));
        assert_eq!(judged(None, Some(&none), point), Some(false));
        assert_eq!(judged(None, None, point), None);
    }

    /// Where nothing can tell, a directory is left with why, unentered;
    /// files beside it still go.
    #[test]
    fn a_directory_nothing_can_place_is_left() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("code")).unwrap();
        std::fs::write(dir.path().join("code/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(dir.path().join("notes"), "x\n").unwrap();
        let opened = rustix::fs::open(dir.path(), dir_flags(), Mode::empty()).unwrap();
        let mounts = Mounts {
            listed: None,
            unknown: true,
        };
        let mut removal = Removal::default();
        let mut walk = Walk {
            mounts: &mounts,
            removal: &mut removal,
        };
        empty(&opened, dir.path(), &[], &mut walk, 0);
        assert_eq!(removal.removed, 1);
        assert_eq!(
            removal.left,
            [(
                dir.path().join("code"),
                "cannot tell whether it is a mount point".to_owned()
            )]
        );
        assert!(dir.path().join("code/main.rs").exists());
    }
}
