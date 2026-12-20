//! `andromeda-init` steps 2 and 3 (T04 §4.11), also `--prepare` in the VM
//! form (T12 §4.10): the accounts exist, the runtime directories and the
//! missing top-level directories of the state volume exist with the owners
//! and modes of 00 §3.2 and §3.3, and the workspace is where T12 §4.5 puts
//! it.
//!
//! An existing directory is never changed: a `kernel/` that is too open
//! stops the start instead of being quietly repaired (F07 §3.5). The one
//! exception is a volume root that is empty and owned by someone else (a
//! fresh bind mount owned by root, T12 §4.5; a freshly formatted disk's
//! `lost+found` does not count): nothing can be lost there.
//!
//! Root changes owners and modes through descriptors, never by path: each
//! directory is created with `mkdirat` in its opened parent and reopened
//! with `O_NOFOLLOW | O_DIRECTORY` before `fchown` and `fchmod`, so a link
//! swapped in by the kernel account (which owns the volume root) is never
//! followed, whatever else runs at the time.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::accounts::AccountDb;
use crate::config::Accounts;

/// Who owns what, resolved from the account names of the deployment file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owners {
    pub kernel: (u32, u32),
    /// The group named after the harness account (`lisa`), for `LISA_HOME`.
    pub harness_gid: u32,
    pub tool: (u32, u32),
    pub workspace_gid: u32,
    pub operators_gid: u32,
}

impl Owners {
    /// Everything owned by one account: init without root, where the three
    /// principals share one uid (T04 §4.11, `degraded`).
    #[must_use]
    pub fn single((uid, gid): (u32, u32)) -> Self {
        Self {
            kernel: (uid, gid),
            harness_gid: gid,
            tool: (uid, gid),
            workspace_gid: gid,
            operators_gid: gid,
        }
    }
}

/// Where the directories go. Production values come from [`Layout::from_paths`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub home: PathBuf,
    pub runtime_dir: PathBuf,
    pub sandbox_dir: Option<PathBuf>,
    /// `/run/user`; the tool account's directory goes under it.
    pub user_runtime_root: Option<PathBuf>,
    /// The desktop runtime directory, only on a `gui` deployment.
    pub desktop_dir: Option<PathBuf>,
    /// `/workspace`. Placed by init only in the container form; the VM's
    /// `workspace.mount` binds it (T12 §4.5).
    pub workspace: PathBuf,
    pub place_workspace: bool,
}

impl Layout {
    #[must_use]
    pub fn from_paths(paths: &andromeda_core::Paths, gui: bool, container: bool) -> Self {
        Self {
            home: paths.home().to_owned(),
            runtime_dir: paths.runtime_dir().to_owned(),
            sandbox_dir: paths.spawner_private_dir().map(Path::to_owned),
            user_runtime_root: paths
                .agent_runtime_dir(0)
                .and_then(|p| p.parent().map(Path::to_owned)),
            desktop_dir: if gui {
                paths.desktop_runtime_dir()
            } else {
                None
            },
            workspace: paths.workspace(),
            place_workspace: container,
        }
    }
}

/// Why a step stopped the start: what is wrong and how to fix it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("andromeda-init: {message}\n  fix: {fix}")]
pub struct PrepareError {
    pub message: String,
    pub fix: String,
}

fn fail(message: impl Into<String>, fix: impl Into<String>) -> PrepareError {
    PrepareError {
        message: message.into(),
        fix: fix.into(),
    }
}

fn io_fail(path: &Path, what: &str, e: &io::Error) -> PrepareError {
    fail(
        format!("cannot {what} {}: {e}", path.display()),
        "check the volume is mounted read-write and init runs as root",
    )
}

/// Step 2: the three accounts and the groups exist (and are distinct, and
/// neither the harness nor the tool account is an operator, as `andromedad`
/// checks again at its own step 2).
///
/// # Errors
/// A missing or colliding account, or an unreadable database.
pub fn resolve_owners(names: &Accounts, db: &dyn AccountDb) -> Result<Owners, PrepareError> {
    let user = |name: &str| -> Result<(u32, u32), PrepareError> {
        db.user(name)
            .map_err(|e| {
                fail(
                    format!("cannot read the account database: {e}"),
                    "check /etc/passwd",
                )
            })?
            .map(|u| (u.uid, u.gid))
            .ok_or_else(|| {
                fail(
                    format!("account \"{name}\" does not exist"),
                    "the image must create it (T12)",
                )
            })
    };
    let group = |name: &str| -> Result<u32, PrepareError> {
        db.group(name)
            .map_err(|e| {
                fail(
                    format!("cannot read the account database: {e}"),
                    "check /etc/group",
                )
            })?
            .map(|g| g.gid)
            .ok_or_else(|| {
                fail(
                    format!("group \"{name}\" does not exist"),
                    "the image must create it (T12)",
                )
            })
    };
    let owners = Owners {
        kernel: user(&names.kernel)?,
        harness_gid: group(&names.harness)?,
        tool: user(&names.tool)?,
        workspace_gid: group(&names.workspace_group)?,
        operators_gid: group(&names.operators_group)?,
    };
    let harness = user(&names.harness)?;
    let (k, h, t) = (owners.kernel.0, harness.0, owners.tool.0);
    if k == h || k == t || h == t || [k, h, t].contains(&0) {
        return Err(fail(
            "the kernel, harness and tool accounts must be three distinct, non-root users",
            "give each account its own uid (T12)",
        ));
    }
    // Neither LISA nor a tool may be an operator: the operators group is
    // a principal of its own (T04 §4.4).
    let operators = db
        .group(&names.operators_group)
        .map_err(|e| {
            fail(
                format!("cannot read the account database: {e}"),
                "check /etc/group",
            )
        })?
        .map(|g| g.members)
        .unwrap_or_default();
    for (name, (_, gid)) in [(&names.harness, harness), (&names.tool, owners.tool)] {
        if operators.iter().any(|m| m == name) || gid == owners.operators_gid {
            return Err(fail(
                format!(
                    "account \"{name}\" is in the operators group \"{}\"",
                    names.operators_group
                ),
                "remove it from the group (T12)",
            ));
        }
    }
    Ok(owners)
}

/// One directory: created with this owner and mode when missing.
struct Dir<'a> {
    path: PathBuf,
    uid: u32,
    gid: u32,
    mode: u32,
    what: &'a str,
}

/// What [`prepare`] did, for the log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Prepared {
    pub created: Vec<PathBuf>,
    pub adopted: Vec<PathBuf>,
    pub linked: Vec<PathBuf>,
}

/// Step 3. `root` is the uid that owns root-only directories (0 in
/// production; tests pass their own).
///
/// # Errors
/// An existing `kernel/` with group or other permissions, a non-empty
/// volume root owned by someone else, a workspace that cannot be placed,
/// and I/O failures.
pub fn prepare(
    layout: &Layout,
    owners: &Owners,
    root: (u32, u32),
) -> Result<Prepared, PrepareError> {
    let mut done = Prepared::default();
    for d in &runtime_dirs(layout, owners, root) {
        ensure_dir(d, &mut done)?;
    }
    // The volume root, then its top level (00 §3.3).
    let (ku, kg) = owners.kernel;
    volume_root(&layout.home, (ku, kg, 0o755), false, &mut done)?;
    for d in &volume_dirs(&layout.home, owners) {
        ensure_dir(d, &mut done)?;
    }
    check_kernel(&layout.home.join("kernel"), ku)?;
    if layout.place_workspace {
        workspace(layout, owners, &mut done)?;
    }
    tool_home(layout, owners, &mut done)?;
    Ok(done)
}

/// The runtime directories (00 §3.2).
fn runtime_dirs(layout: &Layout, owners: &Owners, root: (u32, u32)) -> Vec<Dir<'static>> {
    let (ku, kg) = owners.kernel;
    let (tu, tg) = owners.tool;
    let mut dirs = vec![Dir {
        path: layout.runtime_dir.clone(),
        uid: ku,
        gid: kg,
        mode: 0o755,
        what: "runtime",
    }];
    if let Some(p) = &layout.sandbox_dir {
        dirs.push(Dir {
            path: p.clone(),
            uid: root.0,
            gid: root.1,
            mode: 0o700,
            what: "helper",
        });
    }
    if let Some(r) = &layout.user_runtime_root {
        dirs.push(Dir {
            path: r.clone(),
            uid: root.0,
            gid: root.1,
            mode: 0o755,
            what: "user runtime",
        });
        dirs.push(Dir {
            path: r.join(tu.to_string()),
            uid: tu,
            gid: tg,
            mode: 0o700,
            what: "agent runtime",
        });
    }
    if let Some(p) = &layout.desktop_dir {
        dirs.push(Dir {
            path: p.clone(),
            uid: tu,
            gid: owners.operators_gid,
            mode: 0o2750,
            what: "desktop",
        });
    }
    dirs
}

/// The top level of the state volume (00 §3.3).
fn volume_dirs(home: &Path, owners: &Owners) -> [Dir<'static>; 6] {
    let (ku, kg) = owners.kernel;
    [
        Dir {
            path: home.join("kernel"),
            uid: ku,
            gid: kg,
            mode: 0o700,
            what: "kernel",
        },
        Dir {
            path: home.join("generations"),
            uid: ku,
            gid: kg,
            mode: 0o700,
            what: "generations",
        },
        Dir {
            path: home.join("harness.d"),
            uid: ku,
            gid: kg,
            mode: 0o755,
            what: "harness views",
        },
        Dir {
            path: home.join("lisa"),
            uid: ku,
            gid: owners.harness_gid,
            mode: 0o3770,
            what: "LISA_HOME",
        },
        Dir {
            path: home.join("logs"),
            uid: ku,
            gid: owners.operators_gid,
            mode: 0o750,
            what: "logs",
        },
        Dir {
            path: home.join("cache"),
            uid: ku,
            gid: kg,
            mode: 0o755,
            what: "cache",
        },
    ]
}

/// An existing `kernel/` is never repaired (F07 §3.5).
fn check_kernel(kernel: &Path, ku: u32) -> Result<(), PrepareError> {
    let meta = fs::symlink_metadata(kernel).map_err(|e| io_fail(kernel, "inspect", &e))?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != ku {
        return Err(fail(
            format!(
                "{} must be a directory owned by uid {ku} with mode 0700 (it is {:o}, uid {}); init does not repair it",
                kernel.display(),
                meta.mode() & 0o7777,
                meta.uid()
            ),
            format!(
                "chown -R {ku} {0} && chmod -R go-rwx {0} (F07 §3.5 runbook)",
                kernel.display()
            ),
        ));
    }
    Ok(())
}

fn ensure_dir(d: &Dir<'_>, done: &mut Prepared) -> Result<(), PrepareError> {
    match fs::symlink_metadata(&d.path) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(fail(
            format!(
                "the {} directory {} exists but is not a directory",
                d.what,
                d.path.display()
            ),
            format!("remove {} and start again", d.path.display()),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = d.path.parent()
                && !parent.exists()
            {
                fs::create_dir_all(parent).map_err(|e| io_fail(parent, "create", &e))?;
            }
            create(&d.path, d.uid, d.gid, d.mode)?;
            done.created.push(d.path.clone());
            Ok(())
        }
        Err(e) => Err(io_fail(&d.path, "inspect", &e)),
    }
}

/// The flags every directory is opened with here.
fn dir_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Create with 0700 in the opened parent, reopen without following a
/// link, then owner, then mode: `chown` clears set-id bits and `mkdir` is
/// subject to the umask, so the final mode is set last.
fn create(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), PrepareError> {
    use rustix::fs::{Mode, mkdirat, open, openat};
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(fail(
            format!("{} has no parent", path.display()),
            "check the configured paths",
        ));
    };
    let dir =
        open(parent, dir_flags(), Mode::empty()).map_err(|e| io_fail(parent, "open", &e.into()))?;
    mkdirat(&dir, name, Mode::RWXU).map_err(|e| io_fail(path, "create", &e.into()))?;
    let fd = openat(&dir, name, dir_flags(), Mode::empty())
        .map_err(|e| io_fail(path, "open", &e.into()))?;
    own_fd(&fd, path, uid, gid, mode)
}

/// Owner and mode of an existing directory, through a descriptor opened
/// without following a link.
fn own(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), PrepareError> {
    let fd = rustix::fs::open(path, dir_flags(), rustix::fs::Mode::empty())
        .map_err(|e| io_fail(path, "open", &e.into()))?;
    own_fd(&fd, path, uid, gid, mode)
}

fn own_fd(
    fd: &rustix::fd::OwnedFd,
    path: &Path,
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<(), PrepareError> {
    use rustix::fs::{Gid, Mode, RawMode, Uid, fchmod, fchown};
    fchown(fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
        .map_err(|e| io_fail(path, "chown", &e.into()))?;
    let raw = RawMode::try_from(mode).map_err(|_| fail(format!("mode {mode:o}"), "a bug"))?;
    fchmod(fd, Mode::from_raw_mode(raw)).map_err(|e| io_fail(path, "chmod", &e.into()))
}

/// Empty, but for a `lost+found` directory (a freshly formatted disk has
/// one, root's).
fn is_empty(path: &Path) -> Result<bool, PrepareError> {
    for entry in fs::read_dir(path).map_err(|e| io_fail(path, "list", &e))? {
        let entry = entry.map_err(|e| io_fail(path, "list", &e))?;
        let lost_found =
            entry.file_name() == "lost+found" && entry.file_type().is_ok_and(|t| t.is_dir());
        if !lost_found {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A volume root (`$ANDROMEDA_HOME` or `/workspace`): created when
/// missing; an empty one owned by someone else is adopted; a non-empty one
/// owned by someone else stops the start (T12 §4.5). `any_group`: only the
/// owner must match (`/workspace` bound from the host, T12 §4.5).
fn volume_root(
    path: &Path,
    (uid, gid, mode): (u32, u32, u32),
    any_group: bool,
    done: &mut Prepared,
) -> Result<(), PrepareError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| io_fail(parent, "create", &e))?;
            }
            create(path, uid, gid, mode)?;
            done.created.push(path.to_owned());
            Ok(())
        }
        Err(e) => Err(io_fail(path, "inspect", &e)),
        Ok(m) if !m.is_dir() => Err(fail(
            format!("{} is not a directory", path.display()),
            "mount the volume there",
        )),
        Ok(m) if m.uid() == uid && (any_group || m.gid() == gid) => Ok(()),
        Ok(m) => {
            if is_empty(path)? {
                own(path, uid, gid, mode)?;
                done.adopted.push(path.to_owned());
                Ok(())
            } else {
                Err(fail(
                    format!(
                        "{} belongs to uid {} gid {}, not {uid}:{gid}, and is not empty",
                        path.display(),
                        m.uid(),
                        m.gid()
                    ),
                    // Not recursive: what is inside has owners of its own
                    // (00 §3.3), which init checks or creates.
                    format!(
                        "chown {uid}:{gid} {} if this volume is meant for Andromeda (the directory itself, not -R), then start again",
                        path.display()
                    ),
                ))
            }
        }
    }
}

/// T12 §4.5: with its own volume `/workspace` is a mount and
/// `$ANDROMEDA_HOME/workspace` links to it; otherwise the real directory
/// is in the state volume and `/workspace` (an empty directory of the
/// image) is replaced by a link to it.
fn workspace(layout: &Layout, owners: &Owners, done: &mut Prepared) -> Result<(), PrepareError> {
    let ws = &layout.workspace;
    let in_home = layout.home.join("workspace");
    let spec = (owners.tool.0, owners.workspace_gid, 0o2775);
    if is_mount(ws)? {
        volume_root(ws, spec, true, done)?;
        return link(&in_home, ws, done);
    }
    volume_root(&in_home, spec, true, done)?;
    match fs::symlink_metadata(ws) {
        Ok(m) if m.file_type().is_symlink() => {}
        Ok(m) if m.is_dir() => {
            if !is_empty(ws)? {
                return Err(fail(
                    format!(
                        "{} is a non-empty directory but not a volume; its files would be hidden",
                        ws.display()
                    ),
                    format!(
                        "mount a volume at {} or move its files into {}",
                        ws.display(),
                        in_home.display()
                    ),
                ));
            }
            fs::remove_dir(ws).map_err(|e| io_fail(ws, "remove the image's empty", &e))?;
        }
        Ok(_) => {
            return Err(fail(
                format!("{} is not a directory", ws.display()),
                "remove it",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_fail(ws, "inspect", &e)),
    }
    link(ws, &in_home, done)
}

/// How to start again after a tool-home refusal, in `andromeda doctor`'s
/// and the executor's words (#494, #495 re-review): andromeda-init runs at
/// the container's start (in a VM, andromeda-prepare.service), never at
/// andromedad's.
const RESTART: &str = "restart the container (in a VM, `systemctl restart \
                       andromeda-prepare.service`, or reboot)";
const ALONE: &str = "restarting andromedad alone does not";

/// The tool account's home, `<workspace>/.home` (`${agent_home}`, 00 §2.2,
/// T06 §10 #6; release item 57). The image creates the account without it
/// (`--no-create-home`, T12) and a fresh workspace is empty, so without this
/// every execution and package query that runs there fails at the
/// launcher's `chdir`. Created owned by the tool account, mode 0700, in the
/// workspace's real directory opened without following a link (the
/// workspace is group-writable, so another principal could plant a link
/// there); `None` from [`real_workspace`] (a VM whose workspace is not on
/// the state volume yet) creates nothing, and andromedad then refuses the
/// runs that need it (`tool_home_unavailable`, T06).
///
/// An existing one is judged on one descriptor opened without following a
/// link: anything but a directory stops the start. The tool account's own
/// is left as it is unless its group or others may write to it
/// ([`andromeda_executor::TOOL_HOME_INSECURE_MODE`]:
/// another principal could plant rc files there), which stops the start and
/// is never chmod-ed. Someone else's is taken over only when empty (no
/// `lost+found` exception: a home is never a volume root), with fchown and
/// fchmod 0700 on that same descriptor, checked again after; otherwise it
/// stops the start (its files would become the tool account's, or stay
/// someone else's in the tool account's home). The remedy is never chown or
/// chmod: inspect, move aside, and a fresh one is made (coordinator).
fn tool_home(layout: &Layout, owners: &Owners, done: &mut Prepared) -> Result<(), PrepareError> {
    use rustix::fs::{Mode, fstat, open};
    use rustix::io::Errno;
    let Some(real) = real_workspace(layout)? else {
        return Ok(());
    };
    let path = real.join(".home");
    let (uid, gid) = owners.tool;
    // Moved aside, never chown-ed or chmod-ed (`never`): either would keep
    // what another account may have planted (coordinator, release item 57).
    let move_aside = |never: &str| {
        format!(
            "inspect {0}, move it aside (or remove it), then {RESTART}: andromeda-init makes a \
             fresh one ({ALONE}). Do not {never} it: that would keep any files planted inside",
            path.display()
        )
    };
    let fd = match open(&path, dir_flags(), Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => {
            create(&path, uid, gid, 0o700)?;
            done.created.push(path);
            return Ok(());
        }
        // A link (`O_NOFOLLOW`) or a file (`O_DIRECTORY`).
        Err(Errno::LOOP | Errno::NOTDIR) => {
            return Err(fail(
                format!(
                    "the tool account's home {} exists but is not a directory",
                    path.display()
                ),
                format!(
                    "remove or rename what is at {} (a file or a link), then {RESTART}; {ALONE}",
                    path.display()
                ),
            ));
        }
        Err(e) => return Err(io_fail(&path, "open", &e.into())),
    };
    let st = fstat(&fd).map_err(|e| io_fail(&path, "inspect", &e.into()))?;
    // `st_mode` is u32 on Linux and u16 on macOS: read through rustix's
    // `Mode` (and masked with a literal, which takes either type), never
    // converted, as `HomesDir::open` does (#495 re-review).
    if st.st_uid == uid {
        if Mode::from_raw_mode(st.st_mode).intersects(Mode::WGRP | Mode::WOTH) {
            return Err(fail(
                format!(
                    "the tool account's home {} is writable by its group or others (mode {:o}): {}",
                    path.display(),
                    st.st_mode & 0o7777,
                    andromeda_executor::TOOL_HOME_INSECURE_MODE,
                ),
                move_aside("chmod"),
            ));
        }
        return Ok(());
    }
    let owner = st.st_uid;
    if !dir_fd_is_empty(&fd, &path)? {
        return Err(fail(
            format!(
                "the tool account's home {} belongs to uid {owner}, not {uid}, and is not empty",
                path.display(),
            ),
            // Not chown: that would turn the checks green and keep what
            // another account may have planted (coordinator, release item
            // 57). A fresh one is made at the next start.
            move_aside("chown"),
        ));
    }
    own_fd(&fd, &path, uid, gid, 0o700)?;
    // Checked again on the same descriptor: still empty, and now the tool
    // account's with mode 0700 (only it and root can write there now).
    let after = fstat(&fd).map_err(|e| io_fail(&path, "inspect", &e.into()))?;
    if after.st_uid != uid || after.st_mode & 0o777 != 0o700 || !dir_fd_is_empty(&fd, &path)? {
        return Err(fail(
            format!(
                "the tool account's home {} changed while it was taken over",
                path.display()
            ),
            move_aside("chown or chmod"),
        ));
    }
    done.adopted.push(path);
    Ok(())
}

/// Whether the directory open at `fd` has no entries, read through that
/// descriptor (never by path): `.` and `..` aside, anything at all, a
/// `lost+found` included, makes it not empty.
fn dir_fd_is_empty(fd: &rustix::fd::OwnedFd, path: &Path) -> Result<bool, PrepareError> {
    let dir = rustix::fs::Dir::read_from(fd).map_err(|e| io_fail(path, "list", &e.into()))?;
    for entry in dir {
        let entry = entry.map_err(|e| io_fail(path, "list", &e.into()))?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The workspace's real directory (T12 §4.5): `/workspace` when it is a
/// volume of its own, otherwise `$ANDROMEDA_HOME/workspace` (in the VM, the
/// directory `workspace.mount` binds after this step). `None` when that is
/// not a directory (not there yet): never a link.
fn real_workspace(layout: &Layout) -> Result<Option<PathBuf>, PrepareError> {
    if is_mount(&layout.workspace)? {
        return Ok(Some(layout.workspace.clone()));
    }
    let in_home = layout.home.join("workspace");
    match fs::symlink_metadata(&in_home) {
        Ok(m) if m.is_dir() => Ok(Some(in_home)),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_fail(&in_home, "inspect", &e)),
    }
}

/// `at` is a symbolic link to `to`: created when missing, accepted when it
/// already points there, refused otherwise.
fn link(at: &Path, to: &Path, done: &mut Prepared) -> Result<(), PrepareError> {
    match fs::read_link(at) {
        Ok(target) if target == to => Ok(()),
        Ok(target) => Err(fail(
            format!(
                "{} links to {}, not {}",
                at.display(),
                target.display(),
                to.display()
            ),
            format!("remove {} and start again", at.display()),
        )),
        Err(_) if at.symlink_metadata().is_ok() => {
            // A directory or file in the way (a link would have read).
            if at.is_dir() && is_empty(at)? {
                fs::remove_dir(at).map_err(|e| io_fail(at, "remove", &e))?;
                std::os::unix::fs::symlink(to, at).map_err(|e| io_fail(at, "link", &e))?;
                done.linked.push(at.to_owned());
                Ok(())
            } else {
                Err(fail(
                    format!(
                        "{} exists and is not a link to {}",
                        at.display(),
                        to.display()
                    ),
                    format!("move its contents to {} and remove it", to.display()),
                ))
            }
        }
        Err(_) => {
            std::os::unix::fs::symlink(to, at).map_err(|e| io_fail(at, "link", &e))?;
            done.linked.push(at.to_owned());
            Ok(())
        }
    }
}

/// A mount point: a directory whose device differs from its parent's.
fn is_mount(path: &Path) -> Result<bool, PrepareError> {
    let Ok(m) = fs::symlink_metadata(path) else {
        return Ok(false);
    };
    if !m.is_dir() {
        return Ok(false);
    }
    let parent = path.parent().unwrap_or(Path::new("/"));
    let p = fs::metadata(parent).map_err(|e| io_fail(parent, "inspect", &e))?;
    Ok(m.dev() != p.dev())
}
