//! `rescue fix-perms` (T10 §4.8, 00 §3.3; T10-17 part 2): `kernel/` back to
//! what andromedad's startup step 3 accepts. Every entry owned by the
//! kernel account, directories at most 0700, files at most 0600 (narrower
//! is kept). Links, FIFOs, sockets and devices are reported, never touched
//! and never opened.
//!
//! The one step that stays root (it changes owners), so nothing is reached
//! by path: the volume root and `kernel/` are opened without following
//! links, the walk opens each entry relative to its parent's descriptor
//! (`O_NOFOLLOW`; its type read first with `fstatat`, so a device is never
//! opened; the opened inode compared with it), and every change goes
//! through that descriptor (`fchown`, `fchmod`). An entry swapped for a
//! link after the listing is refused at the open. The lock is T03-15's
//! `VolumeLock`, taken by `run`. `rescue.invoked` is appended through
//! `VolumeLock::as_owner`, as the kernel account (a root-owned `kernel/`,
//! which that refuses, needs `--without-audit`); with `--without-audit`,
//! `logs/rescue.log` is reached by descriptor too.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use andromeda_core::paths::Paths;
use andromeda_runtime::audit_offline::VolumeLock;
use chrono::Utc;
use rustix::fs::{
    AtFlags, Dir, FileType, Gid, Mode, OFlags, Uid, fchmod, fchown, fstat, openat, statat,
};
use serde_json::json;

use super::{Account, direct, failed};
use crate::failure::{CliError, exit};
use crate::messages::{Msg, RescueMsg};
use crate::output::{Output, sanitize_line};

/// How deep the walk goes before it refuses (`kernel/` is shallow).
const MAX_DEPTH: usize = 32;

/// One change the walk found, or an entry it will not touch.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fix {
    Owner { path: PathBuf, from: u32 },
    Mode { path: PathBuf, from: u32, to: u32 },
    Refused { path: PathBuf, why: &'static str },
}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// The volume root and its `kernel/`, opened without following links.
fn open_kernel(paths: &Paths) -> std::io::Result<(OwnedFd, OwnedFd)> {
    let home = rustix::fs::open(paths.home(), dir_flags(), Mode::empty())?;
    let kernel = openat(&home, "kernel", dir_flags(), Mode::empty())?;
    Ok((home, kernel))
}

/// The changes `kernel/` needs; made when `apply`.
fn walk(
    kernel: &OwnedFd,
    path: &Path,
    account: &Account,
    apply: bool,
) -> std::io::Result<Vec<Fix>> {
    let mut fixes = Vec::new();
    visit(kernel, path, true, account, apply, &mut fixes, 0)?;
    Ok(fixes)
}

fn visit(
    fd: &OwnedFd,
    path: &Path,
    dir: bool,
    account: &Account,
    apply: bool,
    fixes: &mut Vec<Fix>,
    depth: usize,
) -> std::io::Result<()> {
    if depth > MAX_DEPTH {
        fixes.push(Fix::Refused {
            path: path.to_owned(),
            why: "nested too deep",
        });
        return Ok(());
    }
    let stat = fstat(fd)?;
    if stat.st_uid != account.uid {
        fixes.push(Fix::Owner {
            path: path.to_owned(),
            from: stat.st_uid,
        });
        if apply {
            fchown(
                fd,
                Some(Uid::from_raw(account.uid)),
                Some(Gid::from_raw(account.gid)),
            )?;
        }
    }
    // `st_mode` is u16 on macOS, u32 on Linux.
    #[allow(clippy::useless_conversion, reason = "the width differs by platform")]
    let mode = u32::from(stat.st_mode) & 0o7777;
    let allowed = if dir { 0o700 } else { 0o600 };
    if mode & !allowed != 0 {
        let to = mode & allowed;
        fixes.push(Fix::Mode {
            path: path.to_owned(),
            from: mode,
            to,
        });
        if apply {
            #[allow(clippy::useless_conversion, reason = "the width differs by platform")]
            let raw = to
                .try_into()
                .map_err(|_| std::io::Error::other("mode out of range"))?;
            fchmod(fd, Mode::from_raw_mode(raw))?;
        }
    }
    if !dir {
        return Ok(());
    }
    let mut names: Vec<std::ffi::OsString> = Vec::new();
    for entry in Dir::read_from(fd)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(
                <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name).to_os_string(),
            );
        }
    }
    names.sort();
    for name in names {
        let child = path.join(&name);
        if let Some((child_fd, directory)) = open_child(fd, &name, &child, fixes)? {
            visit(
                &child_fd,
                &child,
                directory,
                account,
                apply,
                fixes,
                depth + 1,
            )?;
        }
    }
    Ok(())
}

/// Opens the entry `name` of `fd` for the walk: its type read first
/// without opening it (a device is never opened), then opened without
/// following links, and the opened inode compared with the one listed.
/// `None` (and a `Refused`) for anything but a file or directory, or an
/// entry swapped since it was listed.
fn open_child(
    fd: &OwnedFd,
    name: &std::ffi::OsStr,
    child: &Path,
    fixes: &mut Vec<Fix>,
) -> std::io::Result<Option<(OwnedFd, bool)>> {
    let refuse = |fixes: &mut Vec<Fix>, why: &'static str| {
        fixes.push(Fix::Refused {
            path: child.to_owned(),
            why,
        });
        Ok(None)
    };
    let seen = statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let directory = match FileType::from_raw_mode(seen.st_mode) {
        FileType::Directory => true,
        // Another name for a file elsewhere (`ln /etc/shadow kernel/x`):
        // never chowned or chmodded by root (#323 review).
        FileType::RegularFile if seen.st_nlink != 1 => {
            return refuse(fixes, "has other names (hard links)");
        }
        FileType::RegularFile => false,
        FileType::Symlink => return refuse(fixes, "a symbolic link"),
        _ => return refuse(fixes, "not a regular file or directory"),
    };
    let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    if directory {
        flags |= OFlags::DIRECTORY;
    }
    let opened = match openat(fd, name, flags, Mode::empty()) {
        Ok(opened) => opened,
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::MLINK | rustix::io::Errno::NOTDIR) => {
            return refuse(fixes, "changed while it was checked");
        }
        Err(error) => return Err(error.into()),
    };
    let now = fstat(&opened)?;
    if now.st_dev != seen.st_dev || now.st_ino != seen.st_ino {
        return refuse(fixes, "changed while it was checked");
    }
    if !directory && now.st_nlink != 1 {
        return refuse(fixes, "has other names (hard links)");
    }
    Ok(Some((opened, directory)))
}

/// `--without-audit` for fix-perms: `logs/rescue.log` reached by
/// descriptor (the kernel account may not be able to, which is why
/// fix-perms runs), handed to the kernel account.
pub(super) fn unaudited(home: &OwnedFd, account: &Account, line: &str) -> std::io::Result<()> {
    let logs = openat(home, "logs", dir_flags(), Mode::empty())?;
    let flags =
        OFlags::WRONLY | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    // An existing log must be the kernel account's own file with no other
    // name; a new one is created exclusively (#323 review: a hard link to
    // a file of root's is never written to or handed over).
    let (log, created) = match openat(&logs, "rescue.log", flags, Mode::empty()) {
        Ok(log) => (log, false),
        Err(rustix::io::Errno::NOENT) => (
            openat(
                &logs,
                "rescue.log",
                flags | OFlags::CREATE | OFlags::EXCL,
                Mode::RUSR | Mode::WUSR | Mode::RGRP,
            )?,
            true,
        ),
        Err(error) => return Err(error.into()),
    };
    let st = fstat(&log)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(std::io::Error::other("rescue.log is not a regular file"));
    }
    if st.st_nlink != 1 {
        return Err(std::io::Error::other(
            "rescue.log has other names (hard links)",
        ));
    }
    if !created && st.st_uid != account.uid {
        return Err(std::io::Error::other(format!(
            "rescue.log belongs to uid {}, not the kernel account (uid {})",
            st.st_uid, account.uid
        )));
    }
    if created {
        fchown(
            &log,
            Some(Uid::from_raw(account.uid)),
            Some(Gid::from_raw(account.gid)),
        )?;
    }
    let mut file = File::from(log);
    file.write_all(line.as_bytes())?;
    file.sync_all()
}

pub(super) fn io_failed(output: Output, path: &Path, error: &std::io::Error) -> CliError {
    failed(
        output,
        exit::RUNTIME,
        RescueMsg::FileFailed {
            path: sanitize_line(&path.display().to_string()),
            error: sanitize_line(&error.to_string()),
        },
    )
}

/// `rescue fix-perms [--dry-run] [--without-audit]` in direct mode.
/// As root, under `lock` (held until exit).
pub(super) fn fix(
    output: Output,
    lock: &VolumeLock,
    account: &Account,
    dry_run: bool,
    invoked: direct::Invoked,
    yes: bool,
) -> Result<(), CliError> {
    let paths = lock.paths();
    let kernel_path = paths.kernel_dir();
    let (home, kernel) = open_kernel(paths).map_err(|e| io_failed(output, &kernel_path, &e))?;
    let plan = walk(&kernel, &kernel_path, account, false)
        .map_err(|e| io_failed(output, &kernel_path, &e))?;
    let shown = |path: &Path| sanitize_line(&path.display().to_string());
    for fix in &plan {
        output.line(&Msg::Rescue(match fix {
            Fix::Owner { path, from } => RescueMsg::PermsOwner {
                path: shown(path),
                from: *from,
                to: sanitize_line(&account.name),
            },
            Fix::Mode { path, from, to } => RescueMsg::PermsMode {
                path: shown(path),
                from: *from,
                to: *to,
            },
            Fix::Refused { path, why } => RescueMsg::PermsRefused {
                path: shown(path),
                why: (*why).to_owned(),
            },
        }))?;
    }
    let changes = plan
        .iter()
        .filter(|fix| !matches!(fix, Fix::Refused { .. }))
        .count();
    let refused = plan.len() - changes;
    if changes == 0 && refused > 0 {
        // Step 3 refuses them all the same: not "nothing to fix" (#323).
        return Err(failed(
            output,
            exit::RUNTIME,
            RescueMsg::PermsRefusedLeft { count: refused },
        ));
    }
    if changes == 0 {
        return output.line(&Msg::Rescue(RescueMsg::PermsNothing));
    }
    if dry_run {
        return Ok(());
    }
    if !yes && !confirmed(output, changes)? {
        return Err(failed(output, exit::RUNTIME, RescueMsg::PermsCancelled));
    }
    // `rescue.invoked`, written as the kernel account (a thread of its own:
    // this one stays root for the changes).
    let mut data = direct::invoked_data("fix-perms", invoked);
    let audited = match lock.as_owner(|| direct::append_invoked(lock, "fix-perms", &mut data)) {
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
        unaudited(&home, account, &format!("{line}\n")).map_err(|e| io_failed(output, &log, &e))?;
        output.note(&Msg::Rescue(RescueMsg::WithoutAudit { log: shown(&log) }));
    }
    let applied = walk(&kernel, &kernel_path, account, true)
        .map_err(|e| io_failed(output, &kernel_path, &e))?;
    let done = applied
        .iter()
        .filter(|fix| !matches!(fix, Fix::Refused { .. }))
        .count();
    output.line(&Msg::Rescue(RescueMsg::PermsApplied { count: done }))?;
    let left = applied.len() - done;
    if left > 0 {
        return Err(failed(
            output,
            exit::RUNTIME,
            RescueMsg::PermsRefusedLeft { count: left },
        ));
    }
    output.line(&Msg::Rescue(RescueMsg::NextStep))
}

/// Asks on the terminal; without one, `--yes` is needed.
fn confirmed(output: Output, count: usize) -> Result<bool, CliError> {
    use std::io::IsTerminal as _;
    if !std::io::stdin().is_terminal() {
        return Err(failed(output, exit::CONFLICT, RescueMsg::PermsNeedsYes));
    }
    let mut stderr = std::io::stderr();
    let _ = stderr.write_all(
        output
            .render(&Msg::Rescue(RescueMsg::PermsPrompt { count }))
            .as_bytes(),
    );
    let _ = stderr.flush();
    let mut answer = String::new();
    let _ = std::io::stdin().as_fd();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| CliError::runtime(e.to_string()))?;
    Ok(matches!(answer.trim(), "y" | "yes"))
}
