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
//! directory on another filesystem or a mount point (`statx`'s
//! `MOUNT_ROOT`, on Linux) is not entered: it is listed as left. Its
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
    left: Vec<(PathBuf, &'static str)>,
}

fn dir_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Whether `name` in `parent` is a mount point (Linux's `statx`); `false`
/// where that cannot be told, the device number check still applies.
#[cfg(target_os = "linux")]
fn mount_root(parent: &OwnedFd, name: &OsStr) -> bool {
    use rustix::fs::{StatxAttributes, StatxFlags};
    rustix::fs::statx(
        parent,
        name,
        AtFlags::NO_AUTOMOUNT | AtFlags::SYMLINK_NOFOLLOW,
        StatxFlags::empty(),
    )
    .is_ok_and(|r| {
        r.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT)
            && r.stx_attributes.contains(StatxAttributes::MOUNT_ROOT)
    })
}

#[cfg(not(target_os = "linux"))]
fn mount_root(_: &OwnedFd, _: &OsStr) -> bool {
    false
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

/// Remove everything in `dir` but `keep`, never leaving its filesystem.
fn empty(
    dir: &OwnedFd,
    path: &Path,
    keep: &[&str],
    removal: &mut Removal,
    depth: usize,
) -> std::io::Result<()> {
    let dev = dev_of(&fstat(dir)?);
    for name in names(dir)? {
        if keep.iter().any(|kept| OsStr::new(kept) == name) {
            continue;
        }
        remove(dir, &name, &path.join(&name), dev, removal, depth)?;
    }
    Ok(())
}

/// Remove the entry `name` of `parent`: a directory after its content, by
/// descriptor; anything else (a link among them) with `unlinkat`.
fn remove(
    parent: &OwnedFd,
    name: &OsStr,
    path: &Path,
    dev: u64,
    removal: &mut Removal,
    depth: usize,
) -> std::io::Result<()> {
    let seen = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(seen) => seen,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if FileType::from_raw_mode(seen.st_mode) != FileType::Directory {
        return match unlinkat(parent, name, AtFlags::empty()) {
            Ok(()) => {
                removal.removed += 1;
                Ok(())
            }
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(error.into()),
        };
    }
    if dev_of(&seen) != dev || mount_root(parent, name) {
        removal
            .left
            .push((path.to_owned(), "another filesystem or a mount point"));
        return Ok(());
    }
    if depth >= MAX_DEPTH {
        removal.left.push((path.to_owned(), "nested too deep"));
        return Ok(());
    }
    let child = match openat(parent, name, dir_flags(), Mode::empty()) {
        Ok(child) => child,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            removal
                .left
                .push((path.to_owned(), "changed while it was removed"));
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let opened = fstat(&child)?;
    if opened.st_dev != seen.st_dev || opened.st_ino != seen.st_ino {
        removal
            .left
            .push((path.to_owned(), "changed while it was removed"));
        return Ok(());
    }
    let left = removal.left.len();
    empty(&child, path, &[], removal, depth + 1)?;
    drop(child);
    if removal.left.len() > left {
        // Something inside stays, and with it this directory.
        return Ok(());
    }
    match unlinkat(parent, name, AtFlags::REMOVEDIR) {
        Ok(()) => removal.removed += 1,
        Err(rustix::io::Errno::NOENT) => {}
        Err(rustix::io::Errno::BUSY) => {
            removal
                .left
                .push((path.to_owned(), "another filesystem or a mount point"));
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Empty one target; a missing one is nothing to do.
fn reset_target(
    home: &OwnedFd,
    target: &Target,
    path: &Path,
    removal: &mut Removal,
) -> std::io::Result<()> {
    let parent = match &target.parent {
        Parent::Home => None,
        Parent::Own(dir) => match rustix::fs::open(dir, dir_flags(), Mode::empty()) {
            Ok(fd) => Some(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(error) => return Err(error.into()),
        },
    };
    let parent = parent.as_ref().unwrap_or(home);
    let seen = match statat(parent, &target.name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(seen) => seen,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if FileType::from_raw_mode(seen.st_mode) != FileType::Directory {
        // `harness` (a link to the view), or a file where a directory was.
        return match unlinkat(parent, &target.name, AtFlags::empty()) {
            Ok(()) => {
                removal.removed += 1;
                Ok(())
            }
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(error.into()),
        };
    }
    let dir = match openat(parent, &target.name, dir_flags(), Mode::empty()) {
        Ok(dir) => dir,
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            removal
                .left
                .push((path.to_owned(), "changed while it was removed"));
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    empty(&dir, path, target.keep, removal, 0)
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
    for (target, path) in targets.iter().zip(&listed) {
        reset_target(&home, target, path, &mut removal)
            .map_err(|e| perms::io_failed(output, path, &e))?;
    }
    for (path, why) in &removal.left {
        output.line(&Msg::Rescue(RescueMsg::ResetLeft {
            path: sanitize_line(&path.display().to_string()),
            why: (*why).to_owned(),
        }))?;
    }
    output.line(&Msg::Rescue(RescueMsg::ResetDone {
        removed: removal.removed,
        left: removal.left.len(),
    }))?;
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
        let answer = context.request_raw(
            &client,
            Method::Post,
            "/v2/generations/rollback",
            Some(&body),
        )?;
        return Output::raw(&answer);
    }
    let answer = context.request(
        &client,
        Method::Post,
        "/v2/generations/rollback",
        Some(&body),
    )?;
    let made = answer["generation"]
        .as_u64()
        .or_else(|| answer["meta"]["generation"].as_u64())
        .or_else(|| answer["current"].as_u64());
    output.line(&Msg::Rescue(RescueMsg::ResetHarnessDone {
        generation: made,
    }))
}
