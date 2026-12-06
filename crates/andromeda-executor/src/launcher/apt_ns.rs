//! The apt channel's mount and PID namespace (T06 §4.4.3, T06-18 D1 (a),
//! D2 (b)): prevention for the integrity anchors.
//!
//! The root-mode launcher still holds `CAP_SYS_ADMIN` from the worker's
//! bounding set. Before it narrows to the five package-manager
//! capabilities, and before Landlock (which forbids changing the mount
//! topology):
//! 1. [`enter`]: a new mount and PID namespace. The mount namespace is a
//!    slave of the host's, so nothing mounted here propagates out and the
//!    host's unmounts still propagate in. Every anchor that exists
//!    ([`crate::package::READ_ONLY_ANCHORS`], and the deployment's own from
//!    the spec) is bound onto itself read-only, `nosuid` and `nodev`; an anchor that
//!    is a symbolic link stops the run. An empty tmpfs covers `/run`
//!    (`andromedad`'s and the helper's sockets, systemd's, D-Bus's), with
//!    the run's TMPDIR bound back in. Nothing else runs in the namespace
//!    yet, so the moment between a bind and its remount read-only is
//!    nobody's.
//! 2. [`start_init`]: the namespace's pid 1 is a fresh `run --apt-init`
//!    of this binary. The launcher hands it the spec over a socket pair
//!    (its standard input), relays its status lines to the status FIFO,
//!    and stays a capability-less waiter that exits as the run did.
//! 3. [`init`] (pid 1): a `/proc` of its own, then the mounts checked from
//!    `/proc/self/mountinfo`; any failure exits with 125 before any apt
//!    code runs. It then confines itself as the launcher always did,
//!    starts the program as pid 2 and reaps every process of the run until
//!    the program exits. Its own exit has the kernel kill what is left in
//!    the namespace. The worker's signals reach the program directly (its
//!    process group and cgroup), so pid 1 needs no handler: the kernel
//!    drops what it does not handle.
//!
//! No `unsafe`: processes are started with [`Command`], mounts made with
//! `rustix`.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::fs::CWD;
use rustix::io::Errno;
use rustix::mount::{
    MountFlags, MountPropagationFlags, MoveMountFlags, OpenTreeFlags, mount, mount_bind_recursive,
    mount_change, mount_remount, move_mount, open_tree,
};
use rustix::process::{Pid, WaitOptions};
use rustix::thread::{CapabilitySet, CapabilitySets, UnshareFlags};
use serde::{Deserialize, Serialize};

use super::linux::{Failure, Never};
use super::spec::{EXIT_LAUNCH_FAILED, StatusFailure, StatusLine};
use crate::package::{AptSpec, READ_ONLY_ANCHORS};
use crate::proto::SpawnId;

const STEP: &str = "namespace";

/// The anchors that exist here, in a fixed order: the compiled-in system
/// list, then the deployment's own (`own`, from the spec).
///
/// # Errors
/// An anchor is a symbolic link (a bind would follow it).
pub(super) fn anchors(own: &[PathBuf]) -> Result<Vec<PathBuf>, Failure> {
    let mut out = Vec::new();
    for path in READ_ONLY_ANCHORS
        .iter()
        .map(Path::new)
        .chain(own.iter().map(PathBuf::as_path))
    {
        push_existing(&mut out, path)?;
    }
    out.dedup();
    Ok(out)
}

fn push_existing(out: &mut Vec<PathBuf>, path: &Path) -> Result<(), Failure> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(Failure::new(
            STEP,
            format!("the anchor {} is a symbolic link", path.display()),
        )),
        Ok(_) => {
            out.push(path.to_path_buf());
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(Failure::io(STEP, &path.display().to_string(), &err)),
    }
}

fn errno(what: &str) -> impl FnOnce(Errno) -> Failure + '_ {
    move |e| Failure::errno(STEP, what, e)
}

const READ_ONLY: MountFlags = MountFlags::BIND
    .union(MountFlags::RDONLY)
    .union(MountFlags::NOSUID)
    .union(MountFlags::NODEV);

/// Bind `path` onto itself, then remount that bind (and any mount below
/// it) read-only, `nosuid`, `nodev`.
fn bind_read_only(path: &Path) -> Result<(), Failure> {
    let shown = path.display().to_string();
    mount_bind_recursive(path, path).map_err(errno(&shown))?;
    for point in mounts_at_or_below(path)? {
        mount_remount(&point, READ_ONLY, c"").map_err(errno(&shown))?;
    }
    Ok(())
}

/// The mount points at `path` or below it, from this namespace's
/// `/proc/self/mountinfo`.
fn mounts_at_or_below(path: &Path) -> Result<Vec<PathBuf>, Failure> {
    let text = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|err| Failure::io(STEP, "/proc/self/mountinfo", &err))?;
    let mut points: Vec<PathBuf> = parse_mountinfo(&text)
        .into_iter()
        .map(|m| m.point)
        .filter(|p| p.starts_with(path))
        .collect();
    points.sort();
    points.dedup();
    Ok(points)
}

/// Steps 1: the mount and PID namespace, the read-only anchors, `/run`
/// and, for a selfcheck, its read-only probe. Returns the anchors bound.
///
/// # Errors
/// `CAP_SYS_ADMIN` is not effective, or any step fails: the run exits with
/// 125 before any apt code.
pub(super) fn enter(
    tmpdir: &Path,
    ro_probe: Option<&Path>,
    own: &[PathBuf],
) -> Result<Vec<PathBuf>, Failure> {
    let held = rustix::thread::capabilities(None).map_err(errno("capget"))?;
    if !held.effective.contains(CapabilitySet::SYS_ADMIN) {
        return Err(Failure::new(STEP, "CAP_SYS_ADMIN is not effective"));
    }
    // This process is single-threaded (checked before), so nothing else
    // shares the file-system state being unshared.
    #[allow(deprecated)]
    rustix::thread::unshare(UnshareFlags::NEWNS | UnshareFlags::NEWPID)
        .map_err(errno("unshare"))?;
    mount_change(
        "/",
        MountPropagationFlags::DOWNSTREAM | MountPropagationFlags::REC,
    )
    .map_err(errno("/"))?;
    let anchors = anchors(own)?;
    for anchor in &anchors {
        bind_read_only(anchor)?;
    }
    cover_run(tmpdir)?;
    if let Some(probe) = ro_probe {
        bind_read_only(probe)?;
    }
    Ok(anchors)
}

/// An empty tmpfs on `/run`, with the TMPDIR (under `/run` in every
/// deployment) bound back in at its own path.
fn cover_run(tmpdir: &Path) -> Result<(), Failure> {
    let shown = tmpdir.display().to_string();
    let tree = if tmpdir.starts_with("/run") {
        Some(
            open_tree(
                CWD,
                tmpdir,
                OpenTreeFlags::OPEN_TREE_CLONE
                    | OpenTreeFlags::OPEN_TREE_CLOEXEC
                    | OpenTreeFlags::AT_RECURSIVE
                    | OpenTreeFlags::AT_SYMLINK_NOFOLLOW,
            )
            .map_err(errno(&shown))?,
        )
    } else {
        None
    };
    mount(
        "tmpfs",
        "/run",
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        c"mode=0755",
    )
    .map_err(errno("/run"))?;
    if let Some(tree) = tree {
        std::fs::DirBuilder::new()
            .recursive(true)
            .create(tmpdir)
            .map_err(|err| Failure::io(STEP, &shown, &err))?;
        move_mount(
            tree.as_fd(),
            c"",
            CWD,
            tmpdir,
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )
        .map_err(errno(&shown))?;
    }
    Ok(())
}

/// What the launcher hands the namespace's pid 1.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InitInput {
    pub spec: AptSpec,
    /// The launcher joined the run's cgroup (pid 1 was born in it).
    pub cgroup: bool,
    /// The anchors the launcher bound, for pid 1 to check.
    pub anchors: Vec<PathBuf>,
}

/// What pid 1 tells the launcher, one JSON line each.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum InitEvent {
    /// A line for the status FIFO, relayed as it is.
    Status(String),
    /// The program runs (its `execve` succeeded): the FIFO closes.
    Started,
    /// The program's wait status, raw.
    Exit(i32),
}

/// Step 2, in the launcher: start pid 1, relay, wait, and exit as the run
/// did. Never returns but with the failure to start pid 1.
///
/// # Errors
/// Pid 1 could not be started or given its input.
pub(super) fn start_init(
    id: &SpawnId,
    input: &InitInput,
    status: &mut File,
) -> Result<Never, Failure> {
    let (mut link, theirs) =
        UnixStream::pair().map_err(|err| Failure::io(STEP, "socketpair", &err))?;
    let mut child = Command::new("/proc/self/exe")
        .args(["run", "--apt-init", &id.to_string()])
        .env_clear()
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .spawn()
        .map_err(|err| Failure::io(STEP, "the namespace's init", &err))?;
    // The launcher keeps nothing from here on, not even in its bounding set
    // (D1 (a): out of every set). A drop that fails ends the run: pid 1 is
    // killed, which takes the namespace with it (#262 review).
    if let Err(failure) = drop_all() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(failure);
    }
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    // A signal to the run's group reaches the program itself; this process
    // only passes its exit on, so it must not die of one first.
    let caught = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    for signal in [
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGHUP,
    ] {
        let _ = signal_hook::flag::register(signal, std::sync::Arc::clone(&caught));
    }
    let sent = serde_json::to_vec(input)
        .map_err(|err| Failure::new(STEP, err.to_string()))
        .and_then(|text| {
            link.write_all(&text)
                .and_then(|()| link.shutdown(std::net::Shutdown::Write))
                .map_err(|err| Failure::io(STEP, "the namespace's init", &err))
        });
    let relay = sent.map(|()| relay(&link, status));
    let exit = child
        .wait()
        .ok()
        .map(std::os::unix::process::ExitStatusExt::into_raw);
    match relay {
        Ok(Relayed {
            reported: true,
            exit: Some(raw),
            ..
        }) => mirror(raw),
        Ok(Relayed { reported: true, .. }) => {
            mirror(exit.unwrap_or(i32::from(EXIT_LAUNCH_FAILED) << 8))
        }
        Ok(Relayed {
            reported: false, ..
        }) => Err(Failure::new(
            STEP,
            "the namespace's init ended without reporting",
        )),
        Err(failure) => Err(failure),
    }
}

/// Empty every capability set of this thread, the bounding set first
/// (`SETPCAP` last, as removing from it needs `SETPCAP`), and check it.
///
/// # Errors
/// A `prctl` or `capset` failed, or something is still held.
fn drop_all() -> Result<(), Failure> {
    use rustix::thread::{capability_is_in_bounding_set, remove_capability_from_bounding_set};
    let caps = || {
        CapabilitySet::all()
            .iter_names()
            .map(|(_, cap)| cap)
            .filter(|cap| *cap != CapabilitySet::SETPCAP)
            .chain([CapabilitySet::SETPCAP])
    };
    for cap in caps() {
        if capability_is_in_bounding_set(cap).map_err(errno("bounding set"))? {
            remove_capability_from_bounding_set(cap).map_err(errno("bounding set"))?;
        }
    }
    rustix::thread::set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        },
    )
    .map_err(errno("capset"))?;
    let held = rustix::thread::capabilities(None).map_err(errno("capget"))?;
    let bounding = caps()
        .map(|cap| capability_is_in_bounding_set(cap).map_err(errno("bounding set")))
        .collect::<Result<Vec<_>, _>>()?;
    if !(held.effective | held.permitted | held.inheritable).is_empty() || bounding.contains(&true)
    {
        return Err(Failure::new(
            STEP,
            "the waiting launcher still holds capabilities",
        ));
    }
    Ok(())
}

/// What the relay saw.
struct Relayed {
    /// A status line went to the FIFO.
    reported: bool,
    /// The program's raw wait status.
    exit: Option<i32>,
}

fn relay(link: &UnixStream, status: &mut File) -> Relayed {
    let mut seen = Relayed {
        reported: false,
        exit: None,
    };
    for read in BufReader::new(link).lines() {
        let Ok(event) = read else { break };
        match serde_json::from_str::<InitEvent>(&event) {
            Ok(InitEvent::Status(text)) => {
                let _ = status.write_all(text.as_bytes());
                seen.reported = true;
            }
            // The FIFO closes: the worker reads end-of-file after
            // `applied`, as after an `execve`.
            Ok(InitEvent::Started) => {
                if let Ok(null) = File::options().write(true).open("/dev/null") {
                    drop(std::mem::replace(status, null));
                }
            }
            Ok(InitEvent::Exit(raw)) => seen.exit = Some(raw),
            Err(_) => break,
        }
    }
    seen
}

/// Exit as the run did: with its code, or by its signal.
fn mirror(raw: i32) -> ! {
    use std::os::unix::process::ExitStatusExt;
    let status = std::process::ExitStatus::from_raw(raw);
    if let Some(code) = status.code() {
        std::process::exit(code);
    }
    if let Some(signal) = status.signal() {
        let _ = signal_hook::low_level::emulate_default_handler(signal);
        std::process::exit(128 + signal);
    }
    std::process::exit(i32::from(EXIT_LAUNCH_FAILED));
}

/// `run --apt-init <id>`, the namespace's pid 1: read the input from the
/// launcher, report any failure back to it.
pub(super) fn run_init(
    id: &SpawnId,
    inherited: Result<(), Failure>,
    confine: impl FnOnce(&InitInput, &mut Link) -> Result<Never, Failure>,
) -> std::process::ExitCode {
    let mut link = match std::io::stdin().as_fd().try_clone_to_owned() {
        Ok(fd) => Link(UnixStream::from(fd)),
        Err(err) => {
            eprintln!("andromeda-sandbox: apt init: {err}");
            return std::process::ExitCode::from(EXIT_LAUNCH_FAILED);
        }
    };
    let failure = match inherited.and_then(|()| read_input(&mut link.0, id)) {
        Ok(input) => match confine(&input, &mut link) {
            Ok(never) => match never {},
            Err(failure) => failure,
        },
        Err(failure) => failure,
    };
    link.status(&StatusLine::Failed(StatusFailure {
        step: failure.step.to_owned(),
        errno: failure.errno,
        message: failure.message,
    }));
    std::process::ExitCode::from(failure.exit)
}

fn read_input(link: &mut UnixStream, id: &SpawnId) -> Result<InitInput, Failure> {
    let mut text = Vec::new();
    link.take(16 << 20)
        .read_to_end(&mut text)
        .map_err(|err| Failure::io(STEP, "the launcher's input", &err))?;
    let input: InitInput =
        serde_json::from_slice(&text).map_err(|err| Failure::new(STEP, err.to_string()))?;
    input
        .spec
        .validate(id)
        .map_err(|err| Failure::new("spec", err.to_string()))?;
    Ok(input)
}

/// Pid 1's channel to the launcher.
pub(super) struct Link(UnixStream);

impl Link {
    fn send(&mut self, event: &InitEvent) {
        if let Ok(mut text) = serde_json::to_vec(event) {
            text.push(b'\n');
            let _ = self.0.write_all(&text);
        }
    }

    /// A status line for the FIFO.
    pub(super) fn status(&mut self, line: &StatusLine) {
        if let Ok(text) = line.to_line() {
            self.status_text(&text);
        }
    }

    /// A status line for the FIFO, already serialized.
    pub(super) fn status_text(&mut self, text: &str) {
        self.send(&InitEvent::Status(text.to_owned()));
    }
}

/// Step 3, first part (pid 1): a `/proc` of this PID namespace, and the
/// mounts checked.
///
/// # Errors
/// The mount fails, or a mount is not what step 1 made.
pub(super) fn own_proc(input: &InitInput) -> Result<(), Failure> {
    if rustix::process::getpid().as_raw_nonzero().get() != 1 {
        return Err(Failure::new(STEP, "the init is not pid 1 of its namespace"));
    }
    mount(
        "proc",
        "/proc",
        "proc",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        None,
    )
    .map_err(errno("/proc"))?;
    let text = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|err| Failure::io(STEP, "/proc/self/mountinfo", &err))?;
    let probe = input.spec.resolved.ro_probe.as_deref();
    check_mounts(
        &parse_mountinfo(&text),
        &input.anchors,
        &input.spec.resolved.tmpdir,
        probe,
    )
    .map_err(|message| Failure::new(STEP, message))
}

/// Step 3, last part (pid 1): start the program as pid 2, tell the
/// launcher, and reap every process of the run until the program exits.
///
/// # Errors
/// The program could not be executed.
pub(super) fn reap(mut command: Command, link: &mut Link) -> Result<Never, Failure> {
    let child = command
        .stdin(Stdio::null())
        .spawn()
        .map_err(|err| Failure {
            step: "exec",
            errno: err.raw_os_error(),
            message: format!("execve: {err}"),
            exit: EXIT_LAUNCH_FAILED,
        })?;
    // Pid 1 keeps nothing while it waits; its bounding set is already the
    // five (it has no SETPCAP left to narrow it further). A drop that fails
    // ends the run before the start is reported: the failure goes to the
    // status FIFO and pid 1's exit kills the program (#262 review).
    let dropped = rustix::thread::set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        },
    )
    .map_err(errno("capset"))
    .and_then(|()| {
        let held = rustix::thread::capabilities(None).map_err(errno("capget"))?;
        if (held.effective | held.permitted | held.inheritable).is_empty() {
            Ok(())
        } else {
            Err(Failure::new(
                STEP,
                "the namespace's init still holds capabilities",
            ))
        }
    });
    if let Err(failure) = dropped {
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
        return Err(failure);
    }
    link.send(&InitEvent::Started);
    let program = Pid::from_raw(i32::try_from(child.id()).unwrap_or(0));
    let exit = loop {
        match rustix::process::wait(WaitOptions::empty()) {
            Ok(Some((pid, status))) if Some(pid) == program => break status.as_raw(),
            Ok(Some(_)) | Err(Errno::INTR) => {}
            // Nothing left to wait for: the program's status was lost.
            Ok(None) | Err(_) => break i32::from(EXIT_LAUNCH_FAILED) << 8,
        }
    };
    link.send(&InitEvent::Exit(exit));
    // The kernel kills what is left in the namespace as pid 1 exits.
    std::process::exit(0);
}

/// Replace the current process image (no namespace).
pub(super) fn exec(mut command: Command) -> std::io::Error {
    command.exec()
}

/// One line of `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MountLine {
    pub point: PathBuf,
    /// The per-mount options (`ro`, `nosuid`, …).
    pub options: Vec<String>,
    pub fstype: String,
}

/// Parse `/proc/self/mountinfo`, unescaping `\ooo` in mount points.
pub(super) fn parse_mountinfo(text: &str) -> Vec<MountLine> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let dash = fields.iter().position(|f| *f == "-")?;
            Some(MountLine {
                point: PathBuf::from(unescape(fields.get(4)?)),
                options: fields.get(5)?.split(',').map(str::to_owned).collect(),
                fstype: (*fields.get(dash + 1)?).to_owned(),
            })
        })
        .collect()
}

fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..=i + 3]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let value = bytes[i + 1..=i + 3]
                .iter()
                .fold(0_u32, |n, b| n * 8 + u32::from(b - b'0'));
            out.push(u8::try_from(value).unwrap_or(b'?'));
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What step 1 must have left, as the topmost mount at each path:
/// every anchor (and the selfcheck's probe) read-only, `nosuid` and
/// `nodev`; `/run` a tmpfs with the TMPDIR a writable mount in it; `/proc`
/// a procfs.
pub(super) fn check_mounts(
    mounts: &[MountLine],
    anchors: &[PathBuf],
    tmpdir: &Path,
    probe: Option<&Path>,
) -> Result<(), String> {
    let top = |path: &Path| mounts.iter().rev().find(|m| m.point == path);
    let has = |m: &MountLine, option: &str| m.options.iter().any(|o| o == option);
    for anchor in anchors.iter().map(PathBuf::as_path).chain(probe) {
        let Some(m) = top(anchor) else {
            return Err(format!("{} is not a mount point", anchor.display()));
        };
        if !(has(m, "ro") && has(m, "nosuid") && has(m, "nodev")) {
            return Err(format!(
                "{} is mounted {}, not ro,nosuid,nodev",
                anchor.display(),
                m.options.join(",")
            ));
        }
        // Nothing mounted below an anchor may be writable.
        if let Some(m) = mounts
            .iter()
            .find(|m| m.point.starts_with(anchor) && m.point != anchor && !has(m, "ro"))
        {
            return Err(format!("{} is writable", m.point.display()));
        }
    }
    match top(Path::new("/run")) {
        Some(m) if m.fstype == "tmpfs" => {}
        _ => return Err("/run is not a tmpfs".into()),
    }
    if tmpdir.starts_with("/run") {
        match top(tmpdir) {
            Some(m) if !has(m, "ro") => {}
            _ => return Err(format!("{} is not mounted back", tmpdir.display())),
        }
    }
    match top(Path::new("/proc")) {
        Some(m) if m.fstype == "proc" => Ok(()),
        _ => Err("/proc is not a procfs".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNTINFO: &str = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
30 22 0:5 / /proc rw,nosuid,nodev,noexec shared:12 - proc proc rw
40 22 8:1 /etc/apt /etc/apt ro,nosuid,nodev,relatime master:1 - ext4 /dev/sda1 rw
41 22 8:1 /etc/my\\040dir /etc/my\\040dir ro,nosuid,nodev - ext4 /dev/sda1 rw
42 22 0:40 / /run rw,nosuid,nodev,noexec - tmpfs tmpfs rw,mode=755
43 42 0:24 /andromeda-sandbox-apt/tmp-1 /run/andromeda-sandbox-apt/tmp-1 rw,nosuid,nodev - tmpfs tmpfs rw
44 22 0:50 / /proc rw,nosuid,nodev,noexec - proc proc rw
";

    fn anchors() -> Vec<PathBuf> {
        vec!["/etc/apt".into(), "/etc/my dir".into()]
    }

    #[test]
    fn mountinfo_lines_parse_and_unescape() {
        let mounts = parse_mountinfo(MOUNTINFO);
        assert_eq!(mounts.len(), 7);
        assert_eq!(mounts[3].point, Path::new("/etc/my dir"));
        assert_eq!(mounts[4].fstype, "tmpfs");
        assert!(mounts[2].options.contains(&"ro".to_owned()));
    }

    #[test]
    fn the_mounts_step_1_makes_pass() {
        let tmp = Path::new("/run/andromeda-sandbox-apt/tmp-1");
        assert_eq!(
            check_mounts(&parse_mountinfo(MOUNTINFO), &anchors(), tmp, None),
            Ok(())
        );
    }

    #[test]
    fn a_writable_or_missing_mount_fails() {
        let tmp = Path::new("/run/andromeda-sandbox-apt/tmp-1");
        let cases = [
            // An anchor that is writable, or not a mount point.
            MOUNTINFO.replace(
                "/etc/apt ro,nosuid,nodev,relatime",
                "/etc/apt rw,nosuid,nodev,relatime",
            ),
            MOUNTINFO.replace(
                "40 22 8:1 /etc/apt /etc/apt",
                "40 22 8:1 /etc/apt /etc/aptx",
            ),
            // A writable mount below an anchor.
            format!("{MOUNTINFO}45 40 8:1 /x /etc/apt/sources.list.d rw - ext4 /dev/sda1 rw\n"),
            // `/run` not covered, the TMPDIR not back, `/proc` not ours.
            MOUNTINFO.replace("- tmpfs tmpfs rw,mode=755", "- ext4 /dev/sda1 rw"),
            MOUNTINFO.replace("/run/andromeda-sandbox-apt/tmp-1 rw", "/run/elsewhere rw"),
            MOUNTINFO.replace(
                "44 22 0:50 / /proc rw,nosuid,nodev,noexec - proc proc rw\n",
                "44 22 0:50 / /proc rw - tmpfs tmpfs rw\n",
            ),
        ];
        for (i, text) in cases.iter().enumerate() {
            assert!(
                check_mounts(&parse_mountinfo(text), &anchors(), tmp, None).is_err(),
                "case {i}"
            );
        }
        // The selfcheck's probe must be a read-only mount too.
        assert!(
            check_mounts(
                &parse_mountinfo(MOUNTINFO),
                &anchors(),
                tmp,
                Some(Path::new("/run/andromeda-sandbox-apt/tmp-1/ro-probe"))
            )
            .is_err()
        );
    }

    #[test]
    fn the_init_events_round_trip() {
        for event in [
            InitEvent::Status("{\"applied\":{}}\n".into()),
            InitEvent::Started,
            InitEvent::Exit(15),
        ] {
            let text = serde_json::to_string(&event).unwrap();
            let back: InitEvent = serde_json::from_str(&text).unwrap();
            assert_eq!(format!("{event:?}"), format!("{back:?}"));
        }
    }
}
