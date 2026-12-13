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
//! configuration: a link there (the single-volume `/workspace`) is followed
//! when root's ([`real_place`]), never removed. Nothing stops the walk;
//! anything left makes the step exit 1. Its
//! `rescue.invoked` (with the paths to empty) is written as the kernel
//! account first, before anything is removed; removing is idempotent, so
//! running it again finishes an interrupted reset.

use std::ffi::{OsStr, OsString};
use std::io::{IsTerminal as _, Write as _};
use std::os::fd::OwnedFd;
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
}

enum Parent {
    Home,
    Own(PathBuf),
}

/// What `all` empties, in order: the workspace first, `kernel/` last.
fn targets(paths: &Paths, keep_workspace: bool) -> Vec<Target> {
    let mut out = Vec::new();
    let own = |path: PathBuf, keep: &'static [&'static str]| {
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
            keep,
        }
    };
    if !keep_workspace {
        out.push(own(paths.workspace(), &[]));
    }
    let cache = paths.cache_dir();
    if cache.parent() != Some(paths.home()) {
        out.push(own(cache, &[]));
    }
    let home = |name: &str, keep: &'static [&'static str]| Target {
        parent: Parent::Home,
        name: name.into(),
        keep,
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

fn shown(target: &Target, paths: &Paths) -> PathBuf {
    match &target.parent {
        Parent::Home => paths.home().join(&target.name),
        Parent::Own(parent) => parent.join(&target.name),
    }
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
}

impl Mounts {
    fn load() -> Self {
        Self {
            listed: std::fs::read_to_string("/proc/self/mountinfo")
                .ok()
                .map(|text| text.lines().filter_map(mount_point).collect()),
        }
    }

    /// Whether the directory open as `dir`, at `path`, is a mount point;
    /// `None` when that cannot be told.
    #[cfg(target_os = "linux")]
    fn is_mount(&self, dir: &OwnedFd, path: &Path) -> Option<bool> {
        use rustix::fs::{StatxAttributes, StatxFlags};
        let reported = rustix::fs::statx(dir, "", AtFlags::EMPTY_PATH, StatxFlags::empty())
            .ok()
            .filter(|r| r.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT))
            .map(|r| r.stx_attributes.contains(StatxAttributes::MOUNT_ROOT));
        reported.or_else(|| self.listed.as_ref().map(|listed| listed.contains(path)))
    }

    /// Elsewhere the device number alone (no bind mounts on macOS).
    #[cfg(not(target_os = "linux"))]
    #[allow(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the Linux version reads it and can be unsure"
    )]
    fn is_mount(&self, _: &OwnedFd, _: &Path) -> Option<bool> {
        Some(false)
    }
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

/// A workspace or cache named by the deployment configuration: where it
/// really is. The single-volume layout makes `/workspace` a link to
/// `$ANDROMEDA_HOME/workspace`: that link is followed (never removed) when
/// it and its directory are root's (or the caller's); a link anyone else
/// could have planted is left, with why. `None` when there is nothing.
fn real_place(parent: &Path, name: &OsStr) -> Result<Option<PathBuf>, String> {
    let dir = match rustix::fs::open(parent, dir_flags(), Mode::empty()) {
        Ok(dir) => dir,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(format!("its directory cannot be opened: {e}")),
    };
    let seen = match statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(seen) => seen,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(format!("cannot be inspected: {e}")),
    };
    let path = parent.join(name);
    if FileType::from_raw_mode(seen.st_mode) != FileType::Symlink {
        return Ok(Some(path));
    }
    let held = fstat(&dir).map_err(|e| format!("its directory cannot be inspected: {e}"))?;
    if !trusted(seen.st_uid) || !trusted(held.st_uid) {
        return Err(format!(
            "a link owned by uid {} in a directory of uid {}: not followed",
            seen.st_uid, held.st_uid
        ));
    }
    match std::fs::canonicalize(&path) {
        Ok(real) => Ok(Some(real)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("its link cannot be followed: {e}")),
    }
}

/// Empty one target; a missing one is nothing to do.
fn reset_target(home: &OwnedFd, home_path: &Path, target: &Target, walk: &mut Walk<'_>) {
    let (parent, name, path) = match &target.parent {
        Parent::Home => (None, target.name.clone(), home_path.join(&target.name)),
        Parent::Own(dir) => {
            let shown = dir.join(&target.name);
            let real = match real_place(dir, &target.name) {
                Ok(Some(real)) => real,
                Ok(None) => return,
                Err(why) => return walk.removal.leave(&shown, why),
            };
            let (Some(up), Some(name)) = (real.parent(), real.file_name()) else {
                return walk.removal.leave(&real, "not a directory to empty");
            };
            let up = match rustix::fs::open(up, dir_flags(), Mode::empty()) {
                Ok(up) => up,
                Err(e) => return walk.removal.leave(&real, format!("cannot be opened: {e}")),
            };
            (Some(up), name.to_os_string(), real.clone())
        }
    };
    let own = parent.is_some();
    let parent = parent.as_ref().unwrap_or(home);
    let seen = match statat(parent, &name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(seen) => seen,
        Err(rustix::io::Errno::NOENT) => return,
        Err(e) => {
            return walk
                .removal
                .leave(&path, format!("cannot be inspected: {e}"));
        }
    };
    if FileType::from_raw_mode(seen.st_mode) != FileType::Directory {
        if own {
            // Resolved already: anything but a directory here is not ours.
            return walk.removal.leave(&path, "not a directory");
        }
        // In the volume: `harness` (a link to the view), a link planted
        // in place of `lisa/`, a file where a directory was. The link
        // goes, never what it points at.
        match unlinkat(parent, &name, AtFlags::empty()) {
            Ok(()) => walk.removal.removed += 1,
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => walk.removal.leave(&path, format!("cannot be removed: {e}")),
        }
        return;
    }
    match openat(parent, &name, dir_flags(), Mode::empty()) {
        Ok(dir) => empty(&dir, &path, target.keep, walk, 0),
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            walk.removal.leave(&path, "changed while it was removed");
        }
        Err(e) => walk.removal.leave(&path, format!("cannot be opened: {e}")),
    }
}

/// F07 §3.8's confirmation: `word` typed on the terminal after `prompt`;
/// without one, `--yes`.
fn confirmed(output: Output, prompt: RescueMsg, word: &str, yes: bool) -> Result<bool, CliError> {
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
    Ok(answer.trim() == word)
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
    if level != Level::All {
        return Err(failed(
            output,
            exit::RUNTIME,
            RescueMsg::ResetDirectPending {
                level: level.name().to_owned(),
            },
        ));
    }
    let paths = lock.paths();
    let home_path = paths.home().to_path_buf();
    let home = rustix::fs::open(&home_path, dir_flags(), Mode::empty())
        .map_err(|e| perms::io_failed(output, &home_path, &e.into()))?;
    let targets = targets(paths, keep_workspace);
    let listed: Vec<PathBuf> = targets.iter().map(|t| shown(t, paths)).collect();
    for path in &listed {
        output.line(&Msg::Rescue(RescueMsg::ResetEmpties {
            path: sanitize_line(&path.display().to_string()),
        }))?;
    }
    output.line(&Msg::Rescue(RescueMsg::ResetKeeps { keep_workspace }))?;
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
    let mut removal = Removal::default();
    let mounts = Mounts::load();
    // Paths as mountinfo writes them.
    let home_real = std::fs::canonicalize(&home_path).unwrap_or_else(|_| home_path.clone());
    let mut walk = Walk {
        mounts: &mounts,
        removal: &mut removal,
    };
    for target in &targets {
        reset_target(&home, &home_real, target, &mut walk);
    }
    for (path, why) in &removal.left {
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
    use crate::client::Method;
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
    let yes = context.yes;
    if !confirmed(output, RescueMsg::ResetHarnessPrompt, "y", yes)? {
        return Err(failed(output, exit::RUNTIME, RescueMsg::PermsCancelled));
    }
    let client = context.client();
    let body = json!({"to": 1});
    if output.json {
        return match client.send_raw(Method::Post, "/v2/generations/rollback", Some(&body)) {
            Ok(answer) => Output::raw(&answer),
            Err(error) if error.status() == Some(404) => Err(failed(
                output,
                exit::NOT_FOUND,
                RescueMsg::ResetRollbackNotServed,
            )),
            Err(error) => Err(CliError::from_client(&error, &client, output)),
        };
    }
    let answer = match client.send(Method::Post, "/v2/generations/rollback", Some(&body)) {
        Ok(answer) => answer,
        Err(error) if error.status() == Some(404) => {
            return Err(failed(
                output,
                exit::NOT_FOUND,
                RescueMsg::ResetRollbackNotServed,
            ));
        }
        Err(error) => return Err(CliError::from_client(&error, &client, output)),
    };
    let made = answer["generation"]
        .as_u64()
        .or_else(|| answer["meta"]["generation"].as_u64())
        .or_else(|| answer["current"].as_u64());
    output.line(&Msg::Rescue(RescueMsg::ResetHarnessDone {
        generation: made,
    }))
}
