//! Supervision of one spawned process (T06 §4.3.4–§4.3.6, §4.5.1).

use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{CWD, Mode};
use rustix::process::Pid;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::process::{Child, ChildStderr, ChildStdout, Command};
use tokio::sync::{mpsc, oneshot, watch};

use super::pty::{self, Master, Terminal, Written};
use super::server::HelperState;
use super::tail::{self, Tail};
use crate::launcher::spec::{
    LandlockPlan, Resolved, ResolvedRlimits, SpawnSpec, StatusFailure, StatusLine, spec_paths,
};
use crate::profile::{MemoryFallback, Profile};
use crate::proto::{
    Attached, Exit, ExitUsage, Frame, HelperMessage, OnDisconnect, PtySize, PtyWritten, Signal,
    SignalTarget, SpawnFailed, SpawnId, SpawnKind, SpawnRequest, SpawnState, Spawned, Started,
    StdioMode,
};

/// `RLIMIT_NPROC` without a cgroup: account-wide (T06 §4.10.2).
pub const FALLBACK_NPROC: u64 = 2048;
/// How long the launcher may take to report `applied` or `failed`.
pub const LAUNCH_TIMEOUT: Duration = Duration::from_secs(10);
/// Grace added to `wall_seconds` before the backstop (T06 §4.3.6).
pub const BACKSTOP_GRACE: Duration = Duration::from_secs(5 + 30);
/// How long a launcher that reported `failed` gets to exit with its own
/// code before it is killed (it closes the status FIFO first).
const FAILED_EXIT_GRACE: Duration = Duration::from_secs(1);
/// Output is read in pieces of this size: one piece may wait for the
/// client while the process keeps being supervised (T06 §4.16 budget).
const READ_CHUNK: usize = 16 * 1024;
/// Standard input frames queued for a process that is slow to read them.
/// More than this closes its standard input instead of blocking the
/// supervision loop (signals arrive on the same connection).
const STDIN_QUEUE: usize = 4;

/// After a terminal's client left, how long the hangup's `SIGHUP` has
/// before the spawn is killed like any other (T06-18).
pub const HANGUP_GRACE: Duration = Duration::from_millis(250);

/// Messages from the connection to the process task.
pub(super) enum ProcControl {
    Signal(Signal, SignalTarget),
    Stdin(Vec<u8>),
    CloseStdin,
    /// Keyboard input for the terminal, with its slot in the client's
    /// window (`pty::Input`).
    Pty(pty::Input),
    /// A new terminal size.
    Resize(PtySize),
    /// Hang the terminal up but stay connected (`hangup`).
    Hangup,
    /// The connection closed.
    Disconnected,
    /// A new connection takes over a detached process.
    Attach(Sink),
}

/// Where a process's messages go: the attached connection, if any.
pub(super) struct Sink {
    out: mpsc::Sender<Frame>,
    done: oneshot::Sender<()>,
}

impl Sink {
    pub(super) const fn new(out: mpsc::Sender<Frame>, done: oneshot::Sender<()>) -> Self {
        Self { out, done }
    }
}

/// Send to the current sink; forget the sink if its connection is gone.
async fn emit(sink: &mut Option<Sink>, frame: Frame) {
    if let Some(s) = sink
        && s.out.send(frame).await.is_err()
    {
        *sink = None;
    }
}

async fn emit_message(sink: &mut Option<Sink>, message: HelperMessage) {
    if let Ok(frame) = message.to_frame() {
        emit(sink, frame).await;
    }
}

/// Send a message only if the connection has room right now.
fn try_emit(sink: &mut Option<Sink>, message: &HelperMessage) {
    if let (Some(s), Ok(frame)) = (sink.as_ref(), message.to_frame())
        && s.out.try_send(frame).is_err()
    {
        *sink = None;
    }
}

/// Send the final message and tell the connection to close.
async fn finish_sink(sink: Option<Sink>, message: HelperMessage) {
    let mut sink = sink;
    emit_message(&mut sink, message).await;
    if let Some(s) = sink {
        let _ = s.done.send(());
    }
}

pub use super::{GATEWAY_PORT, connect_ports, egress_tier, refused_network};

/// The claims a spawn is resolved against. Clients get the current report
/// (after the selftest); the selfcheck gets the startup report, because it
/// tests those claims: resolved against a report a previous refresh
/// already withdrew from, the `egress` check would run under `deny_all`
/// and pass vacuously (#146 review).
#[derive(Debug, Clone, Copy)]
pub(super) struct Basis {
    /// The packet filter counts (the seccomp tier and Landlock ports).
    pub(super) packet_filter: bool,
    /// Spawns get a cgroup.
    pub(super) cgroups: bool,
}

impl Basis {
    pub(super) const fn of(caps: &crate::proto::HelperCapabilities) -> Self {
        Self {
            packet_filter: caps.egress_filter.in_effect(),
            cgroups: caps.cgroup.delegated,
        }
    }
}

fn resolve(
    state: &HelperState,
    request: &SpawnRequest,
    profile: &Profile,
    cgroup_dir: Option<PathBuf>,
    basis: Basis,
) -> Option<Resolved> {
    // `None` only for the kernel account, which H3 refused already.
    let account = state.accounts.spawnable(request.account)?;
    // The same predicate as `andromedad`'s claim (`in_effect`): an
    // installed filter that was not read back does not stand in for the
    // seccomp tier or ports.
    let packet_filter = basis.packet_filter;
    Some(Resolved {
        uid: account.uid,
        gid: account.gid,
        groups: account.groups.clone(),
        rlimits: ResolvedRlimits {
            nofile: profile.nofile,
            // A cgroup limits processes per spawn (its `pids.max` is never
            // `max`); without one, per account. The launcher fails the spawn
            // when it cannot join, so no process runs without either.
            nproc: cgroup_dir.is_none().then_some(FALLBACK_NPROC),
            address_space: (profile.memory_fallback == MemoryFallback::RlimitAs)
                .then_some(request.limits.memory_bytes)
                .flatten(),
        },
        cgroup_dir,
        oom_score_adj: Some(profile.oom_score_adj),
        egress_tier: egress_tier(request.network, packet_filter, profile.landlock_net),
        landlock: Some(LandlockPlan {
            read: profile.read.clone(),
            write: profile.write.clone(),
            devices: profile.devices.clone(),
            exclude: profile.deny.iter().map(|d| d.path.clone()).collect(),
            scopes: profile
                .landlock_scopes
                .iter()
                .map(|s| s.as_str().to_owned())
                .collect(),
            connect_ports: connect_ports(profile.landlock_net, request.network, packet_filter),
        }),
    })
}

pub(super) fn write_spec<T: serde::Serialize>(path: &Path, spec: &T) -> std::io::Result<()> {
    let text = serde_json::to_vec(spec).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(&tmp)?;
    file.write_all(&text)?;
    drop(file);
    std::fs::rename(&tmp, path)
}

fn to_rustix(signal: Signal) -> rustix::process::Signal {
    use rustix::process::Signal as S;
    match signal {
        Signal::Term => S::TERM,
        Signal::Int => S::INT,
        Signal::Hup => S::HUP,
        Signal::Quit => S::QUIT,
        Signal::Kill => S::KILL,
        Signal::Usr1 => S::USR1,
        Signal::Usr2 => S::USR2,
        Signal::Stop => S::STOP,
        Signal::Cont => S::CONT,
        Signal::Winch => S::WINCH,
    }
}

/// Signal name without the `SIG` prefix (Linux numbering).
#[must_use]
pub fn signal_name(number: i32) -> String {
    let name = match number {
        1 => "HUP",
        2 => "INT",
        3 => "QUIT",
        4 => "ILL",
        5 => "TRAP",
        6 => "ABRT",
        7 => "BUS",
        8 => "FPE",
        9 => "KILL",
        10 => "USR1",
        11 => "SEGV",
        12 => "USR2",
        13 => "PIPE",
        14 => "ALRM",
        15 => "TERM",
        16 => "STKFLT",
        17 => "CHLD",
        18 => "CONT",
        19 => "STOP",
        20 => "TSTP",
        21 => "TTIN",
        22 => "TTOU",
        23 => "URG",
        24 => "XCPU",
        25 => "XFSZ",
        26 => "VTALRM",
        27 => "PROF",
        28 => "WINCH",
        29 => "IO",
        30 => "PWR",
        31 => "SYS",
        other => return format!("SIG{other}"),
    };
    name.to_owned()
}

/// Processes in the process group or the session led by `leader`, from
/// `/proc` (T06 §4.10.2). The launcher calls `setsid`, so both equal the
/// main PID; a job started with `set -m` gets its own process group but
/// stays in the session.
#[must_use]
pub fn group_members(leader: u32) -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| {
                    // Fields after the command: state ppid pgrp session …
                    let rest = stat.rsplit_once(')')?.1;
                    let mut fields = rest.split_whitespace().skip(2);
                    let pgrp = fields.next()?.parse::<u32>().ok()?;
                    let session = fields.next()?.parse::<u32>().ok()?;
                    Some(pgrp == leader || session == leader)
                })
                .unwrap_or(false)
        })
        .collect()
}

/// Where a spawn lives: its process group and, when delegated, its cgroup.
pub(super) struct Placement {
    pub(super) pid: u32,
    pub(super) cgroup: Option<PathBuf>,
}

fn kill_pid(pid: u32, signal: rustix::process::Signal) {
    if let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) {
        let _ = rustix::process::kill_process(pid, signal);
    }
}

/// Signal the whole spawn: every process of its cgroup (descendants that
/// called `setsid` included), or, without a cgroup, its process group and
/// every other member of its session.
pub(super) fn deliver(at: &Placement, signal: Signal, target: SignalTarget) {
    let raw = to_rustix(signal);
    match (target, &at.cgroup) {
        (SignalTarget::Process, _) => kill_pid(at.pid, raw),
        (SignalTarget::Group, Some(dir)) if signal == Signal::Kill => super::cgroup::kill(dir),
        (SignalTarget::Group, Some(dir)) => {
            for pid in super::cgroup::members(dir) {
                kill_pid(pid, raw);
            }
        }
        (SignalTarget::Group, None) => {
            if let Some(pid) = i32::try_from(at.pid).ok().and_then(Pid::from_raw) {
                let _ = rustix::process::kill_process_group(pid, raw);
            }
            for member in group_members(at.pid) {
                kill_pid(member, raw);
            }
        }
    }
}

pub(super) async fn read_some<R: AsyncRead + Unpin>(
    pipe: &mut Option<R>,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    match pipe {
        Some(pipe) => pipe.read(buf).await,
        None => std::future::pending().await,
    }
}

/// The launch digest and, when cgroups are delegated, the spawn's cgroup.
fn digest_and_cgroup(
    state: &HelperState,
    request: &SpawnRequest,
    basis: Basis,
) -> Result<(String, Option<PathBuf>), (&'static str, String)> {
    let digest = request
        .launch_digest()
        .map_err(|e| ("spec", e.to_string()))?;
    // A delegation the selftest withdrew is not used: the join would fail.
    let cgroup = state
        .cgroups
        .as_ref()
        .filter(|_| basis.cgroups)
        .and_then(|c| match c.create(request) {
            Ok(dir) => Some(dir),
            Err(err) => {
                eprintln!(
                    "andromeda-sandbox spawner: no cgroup for {}: {err}",
                    request.spawn_id
                );
                None
            }
        });
    if request.require.cgroup && cgroup.is_none() {
        return Err((
            "cgroup",
            "a cgroup is required but could not be created".into(),
        ));
    }
    Ok((digest, cgroup))
}

/// Run one spawn to completion. The connection hears `spawned`, then
/// `started` or `spawn_failed`, then output and finally `exit`.
#[allow(clippy::too_many_lines)]
pub(super) async fn supervise(
    state: Arc<HelperState>,
    request: SpawnRequest,
    profile: Arc<Profile>,
    sink: Sink,
    control: mpsc::Receiver<ProcControl>,
    basis: Basis,
) {
    let id = request.spawn_id;
    let mut sink = Some(sink);
    let (spec_path, status_path) = spec_paths(&state.private_dir, &id);
    let failed = |step: &str, message: String| SpawnFailed {
        spawn_id: id,
        step: step.to_owned(),
        errno: None,
        message,
        exit_code: crate::launcher::spec::EXIT_LAUNCH_FAILED,
    };
    let mut killed = state.kill_watch(&id);
    let (launch_digest, cgroup) = match digest_and_cgroup(&state, &request, basis) {
        Ok(prepared) => prepared,
        Err((step, message)) => {
            state.finish(id, &dummy_exit(id), false);
            finish_sink(sink, HelperMessage::SpawnFailed(failed(step, message))).await;
            return;
        }
    };
    if *killed.borrow() {
        if let Some(dir) = &cgroup {
            super::cgroup::remove(dir).await;
        }
        state.finish(id, &dummy_exit(id), false);
        let message = "kill_all reached the spawn before its launcher started".to_owned();
        finish_sink(sink, HelperMessage::SpawnFailed(failed("killed", message))).await;
        return;
    }
    if let Some(why) = refused_network(request.network, basis.packet_filter) {
        if let Some(dir) = &cgroup {
            super::cgroup::remove(dir).await;
        }
        state.finish(id, &dummy_exit(id), false);
        finish_sink(
            sink,
            HelperMessage::SpawnFailed(failed("network", why.to_owned())),
        )
        .await;
        return;
    }
    let Some(resolved) = resolve(&state, &request, &profile, cgroup.clone(), basis) else {
        if let Some(dir) = &cgroup {
            super::cgroup::remove(dir).await;
        }
        state.finish(id, &dummy_exit(id), false);
        let message = "the kernel account cannot be spawned".to_owned();
        finish_sink(sink, HelperMessage::SpawnFailed(failed("account", message))).await;
        return;
    };
    let spec = SpawnSpec { request, resolved };
    // A terminal (T06-18), root's and 0600, before anything else of the
    // launch exists: a failure leaves nothing to clean up but the cgroup.
    let terminal = match spec.request.stdio.terminal() {
        Some(size) => match pty::allocate(size) {
            Ok(terminal) => Some(terminal),
            Err(err) => {
                if let Some(dir) = &cgroup {
                    super::cgroup::remove(dir).await;
                }
                state.finish(id, &dummy_exit(id), false);
                let failed = failed("pty", err.to_string());
                finish_sink(sink, HelperMessage::SpawnFailed(failed)).await;
                return;
            }
        },
        None => None,
    };
    let launched = start_launcher(&state, &spec, &spec_path, &status_path, terminal);
    let (mut child, status, master) = match launched {
        Ok(started) => started,
        Err((step, message)) => {
            cleanup(&spec_path, &status_path);
            if let Some(dir) = &cgroup {
                super::cgroup::remove(dir).await;
            }
            state.finish(id, &dummy_exit(id), false);
            finish_sink(sink, HelperMessage::SpawnFailed(failed(step, message))).await;
            return;
        }
    };
    let request = spec.request;
    let pid = child.id().unwrap_or(0);
    let at = Placement { pid, cgroup };
    state.update(&id, |entry| entry.pid = pid);
    emit_message(
        &mut sink,
        HelperMessage::Spawned(Spawned {
            spawn_id: id,
            pid,
            cgroup: at.cgroup.clone(),
            launch_digest: launch_digest.clone(),
        }),
    )
    .await;

    let outcome = read_status(&status, &mut child, &mut killed).await;
    drop(status);
    cleanup(&spec_path, &status_path);
    let outcome = match outcome {
        Launch::Applied(applied)
            if applied.launch_digest == launch_digest && applied.spawn_id == id =>
        {
            Ok(applied)
        }
        Launch::Applied(_) => Err((
            StatusFailure {
                step: "launch_digest".into(),
                errno: None,
                message: "launch_digest_mismatch: the launcher ran a different request".into(),
            },
            None,
        )),
        Launch::Failed(failure, status) => Err((failure, status)),
    };
    match outcome {
        Ok(applied) => {
            let program_resolved = applied.program_resolved.clone();
            let started = Started {
                spawn_id: id,
                program_resolved,
                applied,
                launch_digest,
            };
            emit_message(&mut sink, HelperMessage::Started(started)).await;
        }
        Err((failure, status)) => {
            let failed = launch_failed(&mut child, id, &at, failure, status).await;
            if let Some(dir) = &at.cgroup {
                super::cgroup::remove(dir).await;
            }
            state.finish(id, &dummy_exit(id), false);
            finish_sink(sink, HelperMessage::SpawnFailed(failed)).await;
            return;
        }
    }

    let (master, written) = match master.map(Master::new).transpose() {
        Ok(Some((master, written))) => (Some(master), Some(written)),
        Ok(None) => (None, None),
        Err(err) => {
            // Without its master the terminal cannot be relayed: end the
            // spawn as if its client had left.
            eprintln!("andromeda-sandbox spawner: terminal of {id}: {err}");
            deliver(&at, Signal::Kill, SignalTarget::Group);
            (None, None)
        }
    };
    let terminal = (master, written);
    run(state, &request, child, at, sink, control, killed, terminal).await;
}

/// The `spawn_failed` for a launch that never reached `execve` (or ran a
/// different request): kill whatever runs, then report the launcher's code.
async fn launch_failed(
    child: &mut Child,
    id: SpawnId,
    at: &Placement,
    failure: StatusFailure,
    status: Option<ExitStatus>,
) -> SpawnFailed {
    let status = if let Some(status) = status {
        Some(status)
    } else {
        // Before its setsid the launcher has no process group of its own,
        // so also kill it directly.
        deliver(at, Signal::Kill, SignalTarget::Group);
        let _ = child.start_kill();
        child.wait().await.ok()
    };
    let exit_code = status
        .and_then(|s| s.code())
        .and_then(|c| u8::try_from(c).ok())
        .filter(|c| (125..=127).contains(c))
        .unwrap_or(crate::launcher::spec::EXIT_LAUNCH_FAILED);
    SpawnFailed {
        spawn_id: id,
        step: failure.step,
        errno: failure.errno,
        message: failure.message,
        exit_code,
    }
}

/// Write the spec, create the status FIFO and start the launcher. With a
/// terminal, its slave becomes the launcher's fds 0, 1 and 2 and the
/// helper keeps only the master, which is returned.
fn start_launcher(
    state: &HelperState,
    spec: &SpawnSpec,
    spec_path: &Path,
    status_path: &Path,
    terminal: Option<Terminal>,
) -> Result<(Child, pipe::Receiver, Option<std::os::fd::OwnedFd>), (&'static str, String)> {
    let prepare = |err: std::io::Error| ("prepare", err.to_string());
    let (stdin, stdout, stderr, master) = if let Some(Terminal { master, slave }) = terminal {
        let copy = |fd: &std::os::fd::OwnedFd| fd.try_clone().map(Stdio::from);
        let (stdin, stdout) = (
            copy(&slave).map_err(prepare)?,
            copy(&slave).map_err(prepare)?,
        );
        (stdin, stdout, Stdio::from(slave), Some(master))
    } else {
        let stdio = |mode| match mode {
            StdioMode::Pipe => Stdio::piped(),
            // A terminal is the whole plan or nothing (H1).
            StdioMode::Null | StdioMode::Pty { .. } => Stdio::null(),
        };
        let plan = &spec.request.stdio;
        (
            stdio(plan.stdin),
            stdio(plan.stdout),
            stdio(plan.stderr),
            None,
        )
    };
    write_spec(spec_path, spec).map_err(prepare)?;
    rustix::fs::mkfifoat(CWD, status_path, Mode::from_raw_mode(0o600))
        .map_err(|err| prepare(err.into()))?;
    let status = pipe::OpenOptions::new()
        .open_receiver(status_path)
        .map_err(prepare)?;
    let request = &spec.request;
    // The command, and with it the helper's copies of the slave, is gone
    // at the end of this statement: only the launcher holds the slave, so
    // the master reads `EIO` once the spawn's last process closed it.
    let child = Command::new(&state.launcher)
        .args(["run", "--spawn", &request.spawn_id.to_string()])
        .env_clear()
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr)
        .kill_on_drop(false)
        .spawn()
        .map_err(|err| ("launcher", err.to_string()))?;
    Ok((child, status, master))
}

fn dummy_exit(id: SpawnId) -> Exit {
    Exit {
        spawn_id: id,
        exit_code: None,
        signal: None,
        usage: ExitUsage {
            cpu_user_ms: None,
            cpu_sys_ms: None,
            memory_peak_bytes: None,
        },
        oom_kill: false,
        leftovers_killed: 0,
        backstop: false,
    }
}

pub(super) fn cleanup(spec: &Path, status: &Path) {
    let _ = std::fs::remove_file(spec);
    let _ = std::fs::remove_file(spec.with_extension("json.tmp"));
    let _ = std::fs::remove_file(status);
}

pub(super) enum Launch {
    Applied(Box<crate::proto::Applied>),
    /// The failure and, if the launcher already exited, its status.
    Failed(StatusFailure, Option<ExitStatus>),
}

/// Resolves when `kill_all` marks the spawn; never once nothing can.
async fn until_killed(killed: &mut watch::Receiver<bool>) {
    if killed.wait_for(|k| *k).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Read the status FIFO until the launcher's write end closes. A FIFO with
/// no writer reads as end-of-file, so until the first byte arrives an empty
/// read means "not opened yet" unless the launcher has already exited.
///
/// `kill_all` can reach the spawn here, while the launcher still runs as
/// root before `execve` and no `/proc` sweep of the target account can see
/// it (#145 review): every wait also watches the kill flag, and a marked
/// spawn fails at step `killed`, so the caller kills the launcher (not yet
/// reaped: its PID cannot have been reused) before it can exec.
pub(super) async fn read_status(
    status: &pipe::Receiver,
    child: &mut Child,
    killed: &mut watch::Receiver<bool>,
) -> Launch {
    let deadline = tokio::time::Instant::now() + LAUNCH_TIMEOUT;
    let mut text = Vec::new();
    let mut buf = [0_u8; 4096];
    let mut exited = None;
    let killed_failure = || {
        Launch::Failed(
            StatusFailure {
                step: "killed".into(),
                errno: None,
                message: "kill_all reached the spawn before it started".into(),
            },
            None,
        )
    };
    loop {
        if *killed.borrow() {
            return killed_failure();
        }
        if tokio::time::Instant::now() >= deadline {
            return Launch::Failed(
                StatusFailure {
                    step: "launcher".into(),
                    errno: None,
                    message: "the launcher did not report within 10 seconds".into(),
                },
                None,
            );
        }
        match status.try_read(&mut buf) {
            Ok(0) if !text.is_empty() || exited.is_some() => break,
            Ok(0) => {
                if let Ok(Some(status)) = child.try_wait() {
                    // Drain anything written just before exiting.
                    exited = Some(status);
                    continue;
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(2)) => {}
                    () = until_killed(killed) => return killed_failure(),
                }
            }
            Ok(n) => text.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                tokio::select! {
                    _ = tokio::time::timeout_at(deadline, status.readable()) => {}
                    () = until_killed(killed) => return killed_failure(),
                }
            }
            Err(err) => {
                return Launch::Failed(
                    StatusFailure {
                        step: "status".into(),
                        errno: err.raw_os_error(),
                        message: err.to_string(),
                    },
                    exited,
                );
            }
        }
    }
    let last = String::from_utf8_lossy(&text)
        .lines()
        .next_back()
        .map(serde_json::from_str::<StatusLine>);
    match last {
        Some(Ok(StatusLine::Applied(applied))) => {
            // A launcher that wrote `applied` and then exited without a
            // `failed` line ran exec; anything else is a failure.
            Launch::Applied(applied)
        }
        Some(Ok(StatusLine::Failed(failure))) => {
            // The launcher's status writer closes before the process
            // exits (it drops with the launcher's locals), so EOF can come
            // first. Killing it in that gap turned a missing program's 127
            // into 125, now and then. Wait for its own exit, briefly; the
            // kill flag still ends the wait at once.
            let exited = if exited.is_some() {
                exited
            } else {
                tokio::select! {
                    waited = tokio::time::timeout(FAILED_EXIT_GRACE, child.wait()) => {
                        waited.ok().and_then(Result::ok)
                    }
                    () = until_killed(killed) => None,
                }
            };
            Launch::Failed(failure, exited)
        }
        Some(Err(err)) => Launch::Failed(
            StatusFailure {
                step: "status".into(),
                errno: None,
                message: format!("malformed status line: {err}"),
            },
            exited,
        ),
        None => Launch::Failed(
            StatusFailure {
                step: "launcher".into(),
                errno: None,
                message: "the launcher exited without reporting".into(),
            },
            exited,
        ),
    }
}

/// A permit to send one frame to the current client, if there is one.
async fn reserve(out: Option<mpsc::Sender<Frame>>) -> Option<mpsc::OwnedPermit<Frame>> {
    match out {
        Some(out) => out.reserve_owned().await.ok(),
        None => std::future::pending().await,
    }
}

/// Standard input is written by its own task: a process that does not
/// read must not stall the loop that delivers signals and enforces the
/// backstop.
fn stdin_writer(stdin: Option<tokio::process::ChildStdin>) -> Option<mpsc::Sender<Vec<u8>>> {
    let mut pipe = stdin?;
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(STDIN_QUEUE);
    tokio::spawn(async move {
        while let Some(bytes) = rx.recv().await {
            if pipe.write_all(&bytes).await.is_err() {
                break;
            }
        }
    });
    Some(tx)
}

/// The output of a spawn whose main process exited. A terminal ends with
/// `EIO` once the last process holding its slave is gone.
struct Ends {
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    master: Option<Master>,
    bufs: [Vec<u8>; 3],
}

impl tail::Source for Ends {
    async fn next(&mut self) -> Option<Frame> {
        let [out, err, pty] = &mut self.bufs;
        while self.stdout.is_some()
            || self.stderr.is_some()
            || self.master.as_ref().is_some_and(Master::readable)
        {
            tokio::select! {
                read = read_some(&mut self.stdout, out) => match read {
                    Ok(n) if n > 0 => return Some(Frame::Stdout(out[..n].to_vec())),
                    _ => self.stdout = None,
                },
                read = read_some(&mut self.stderr, err) => match read {
                    Ok(n) if n > 0 => return Some(Frame::Stderr(err[..n].to_vec())),
                    _ => self.stderr = None,
                },
                read = pty::read_some(&mut self.master, pty) => {
                    if let Ok(n) = read
                        && n > 0
                    {
                        return Some(Frame::Pty(pty[..n].to_vec()));
                    }
                }
            }
        }
        None
    }
}

/// Resolves at `deadline`; never without one.
async fn until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Supervise a started process until it exits. Nothing in the loop awaits
/// the client: output is read only when the previous piece has been handed
/// to the connection (one piece may wait), and standard input goes through
/// a queue. Signals, `child.wait()` and the backstop therefore always run,
/// even when the client stops reading (T06 §4.12.7). A terminal's output
/// is read like a pipe's; its input and size go to `master`.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn run(
    state: Arc<HelperState>,
    request: &SpawnRequest,
    mut child: Child,
    at: Placement,
    mut sink: Option<Sink>,
    mut control: mpsc::Receiver<ProcControl>,
    mut killed: watch::Receiver<bool>,
    (mut master, mut written): (Option<Master>, Option<Written>),
) {
    let id = request.spawn_id;
    let pid = at.pid;
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let mut stdin = stdin_writer(child.stdin.take());
    let mut out_buf = vec![0_u8; READ_CHUNK];
    let mut err_buf = vec![0_u8; READ_CHUNK];
    let mut pty_buf = vec![0_u8; READ_CHUNK];
    // Set when a terminal's client left: the terminal was hung up, and the
    // spawn is killed at this instant.
    let mut hangup: Option<tokio::time::Instant> = None;
    let backstop = async {
        if request.kind == SpawnKind::Exec {
            tokio::time::sleep(
                Duration::from_secs(u64::from(request.limits.wall_seconds)) + BACKSTOP_GRACE,
            )
            .await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(backstop);
    let mut backstop_fired = false;
    let mut kill_delivered = false;
    let mut detached = false;
    let mut control_open = true;
    // At most one frame waits for the client.
    let mut pending: Option<Frame> = None;
    let status = loop {
        let out = sink.as_ref().map(|s| s.out.clone());
        tokio::select! {
            permit = reserve(out), if pending.is_some() => match (permit, pending.take()) {
                (Some(permit), Some(frame)) => {
                    permit.send(frame);
                }
                _ => sink = None,
            },
            read = read_some(&mut stdout, &mut out_buf), if pending.is_none() => match read {
                Ok(n) if n > 0 => {
                    if sink.is_some() {
                        pending = Some(Frame::Stdout(out_buf[..n].to_vec()));
                    }
                }
                _ => stdout = None,
            },
            read = read_some(&mut stderr, &mut err_buf), if pending.is_none() => match read {
                Ok(n) if n > 0 => {
                    if sink.is_some() {
                        pending = Some(Frame::Stderr(err_buf[..n].to_vec()));
                    }
                }
                _ => stderr = None,
            },
            // The terminal stops being read by itself at `EIO`.
            read = pty::read_some(&mut master, &mut pty_buf), if pending.is_none() => {
                if let Ok(n) = read
                    && n > 0
                    && sink.is_some()
                {
                    pending = Some(Frame::Pty(pty_buf[..n].to_vec()));
                }
            }
            // Each input frame written in full is answered, so the client
            // may send the next (T06 §4.3.6 `pty_written`).
            bytes = pty::written(&mut written), if pending.is_none() => {
                if sink.is_some() {
                    pending = HelperMessage::PtyWritten(PtyWritten { bytes }).to_frame().ok();
                }
            }
            message = control.recv(), if control_open => match message {
                Some(ProcControl::Signal(signal, target)) => deliver(&at, signal, target),
                Some(ProcControl::Stdin(bytes)) => {
                    // A full queue closes standard input rather than
                    // blocking: the process gets end-of-file.
                    if stdin.as_ref().is_some_and(|tx| tx.try_send(bytes).is_err()) {
                        stdin = None;
                    }
                }
                Some(ProcControl::CloseStdin) => stdin = None,
                // The connection admitted the frame into the client's
                // window, for which the queue has room: it waits there
                // until the target reads (`Master::input`). Without a
                // terminal (hung up) or a writer (no slave open any more)
                // it is never answered with `pty_written`.
                Some(ProcControl::Pty(input)) => {
                    if let Some(master) = &master {
                        master.input(input);
                    }
                }
                Some(ProcControl::Resize(size)) => {
                    if let Some(master) = &master {
                        master.resize(size);
                    }
                }
                // As when the client leaves (below), but the connection
                // stays and gets the `exit`.
                Some(ProcControl::Hangup) => {
                    if let Some(master) = master.take() {
                        master.hang_up();
                        hangup = Some(tokio::time::Instant::now() + HANGUP_GRACE);
                    }
                }
                Some(ProcControl::Attach(new)) => {
                    pending = None;
                    sink = Some(new);
                    detached = false;
                    try_emit(&mut sink, &HelperMessage::Attached(Attached {
                        spawn_id: id,
                        pid,
                        state: SpawnState::Running,
                    }));
                }
                Some(ProcControl::Disconnected) | None => {
                    control_open &= !control.is_closed();
                    sink = None;
                    pending = None;
                    if request.on_disconnect == OnDisconnect::Kill {
                        match master.take() {
                            // A terminal is hung up first, as when a real
                            // one goes away: the kernel sends SIGHUP to the
                            // session leader. Whatever is left is killed
                            // after a short grace, like any spawn.
                            Some(master) => {
                                master.hang_up();
                                hangup = Some(tokio::time::Instant::now() + HANGUP_GRACE);
                            }
                            None => deliver(&at, Signal::Kill, SignalTarget::Group),
                        }
                    } else {
                        detached = true;
                        state.update(&id, |entry| entry.attached = false);
                    }
                }
            },
            () = until(hangup) => {
                hangup = None;
                deliver(&at, Signal::Kill, SignalTarget::Group);
            }
            status = child.wait() => break status,
            () = &mut backstop, if !backstop_fired => {
                backstop_fired = true;
                deliver(&at, Signal::Kill, SignalTarget::Group);
            }
            // `kill_all`: delivered here, in the task that reaps the child,
            // so the group is signalled before its PID can be reused.
            () = until_killed(&mut killed), if !kill_delivered => {
                kill_delivered = true;
                deliver(&at, Signal::Kill, SignalTarget::Group);
            }
        }
    };
    drop(stdin);
    // An `attach` that raced with the exit is still in the queue: hand the
    // exit to that connection instead of losing it.
    control.close();
    while let Ok(message) = control.try_recv() {
        if let ProcControl::Attach(new) = message {
            sink = Some(new);
            detached = false;
            try_emit(
                &mut sink,
                &HelperMessage::Attached(Attached {
                    spawn_id: id,
                    pid,
                    state: SpawnState::Exited,
                }),
            );
        }
    }

    // The main process is gone: nothing else of its group may survive.
    let leftovers = match &at.cgroup {
        Some(dir) => super::cgroup::members(dir),
        None => group_members(pid),
    };
    if !leftovers.is_empty() {
        deliver(&at, Signal::Kill, SignalTarget::Group);
    }
    // Two seconds at most, whatever the client does: `kill_all` waits for
    // `finish` below. The client gets what is left after it.
    let mut ends = Ends {
        stdout,
        stderr,
        master,
        bufs: [out_buf, err_buf, pty_buf],
    };
    let out = sink.as_ref().map(|s| &s.out);
    let tail = Tail::gather(&mut ends, pending.take(), out).await;
    drop(ends);

    let (exit_code, signal) = match &status {
        Ok(status) => (status.code(), status.signal().map(signal_name)),
        Err(_) => (None, None),
    };
    let (usage, oom_kill) = match &at.cgroup {
        Some(dir) => {
            let measured = super::cgroup::usage(dir);
            super::cgroup::remove(dir).await;
            measured
        }
        None => (
            ExitUsage {
                cpu_user_ms: None,
                cpu_sys_ms: None,
                memory_peak_bytes: None,
            },
            false,
        ),
    };
    let exit = Exit {
        spawn_id: id,
        exit_code,
        signal,
        usage,
        oom_kill,
        leftovers_killed: u32::try_from(leftovers.len()).unwrap_or(u32::MAX),
        backstop: backstop_fired,
    };
    let keep = detached && sink.is_none() && request.on_disconnect == OnDisconnect::Detach;
    state.finish(id, &exit, keep);
    if tail.dropped() {
        eprintln!("andromeda-sandbox spawner: {id}: the end of its output was dropped");
    }
    // Only an execution's client is told: to `andromedad`'s supervisor any
    // `error` means that the service never ran.
    if let Some(Sink { out, done }) = sink
        && tail.send(&out, exit, request.kind == SpawnKind::Exec).await
    {
        let _ = done.send(());
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    /// A stand-in for a launcher that reports `failed`, closes the status
    /// FIFO, and only exits with `code` after `delay`, as the real one does
    /// when its writer drops before `main` returns.
    fn failing_launcher(dir: &Path, code: u8, delay: &str) -> (pipe::Receiver, Child) {
        let fifo = dir.join("failing.status");
        rustix::fs::mkfifoat(CWD, &fifo, Mode::from_raw_mode(0o600)).unwrap();
        let status = pipe::OpenOptions::new().open_receiver(&fifo).unwrap();
        let line = StatusLine::Failed(StatusFailure {
            step: "resolve".into(),
            errno: Some(2),
            message: "no-such-program: not found".into(),
        })
        .to_line()
        .unwrap();
        let child = Command::new("sh")
            .args([
                "-c",
                "exec 3>\"$1\"; printf '%s' \"$2\" >&3; exec 3>&-; sleep \"$3\"; exit \"$4\"",
                "sh",
            ])
            .arg(&fifo)
            .arg(line)
            .arg(delay)
            .arg(code.to_string())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        (status, child)
    }

    /// CI flake on #159 and #176: a missing program sometimes failed with
    /// 125, not 127. The launcher's status FIFO reaches EOF before the
    /// process exits; the helper took the EOF as the end, found nothing
    /// reaped and killed the launcher, whose exit code was then lost. The
    /// helper now waits for the exit, so the launcher's own code is kept.
    #[tokio::test]
    async fn a_failed_launch_keeps_the_launchers_own_exit_code() {
        let dir = std::env::temp_dir().join(format!("andromeda-failed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (status, mut child) = failing_launcher(&dir, 127, "0.3");
        let (_kill, mut killed) = watch::channel(false);
        let outcome = read_status(&status, &mut child, &mut killed).await;
        let Launch::Failed(failure, exited) = outcome else {
            panic!("the launch did not fail");
        };
        assert_eq!(failure.step, "resolve");
        assert_eq!(exited.and_then(|s| s.code()), Some(127), "{exited:?}");
        let pid = child.id().unwrap_or(0);
        let at = Placement { pid, cgroup: None };
        let failed = launch_failed(&mut child, SpawnId::new(), &at, failure, exited).await;
        assert_eq!((failed.step.as_str(), failed.exit_code), ("resolve", 127));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A stand-in for a launcher still at work before `execve`: it holds
    /// the status FIFO's write end open and never reports.
    fn stuck_launcher(dir: &Path) -> (pipe::Receiver, Child) {
        let fifo = dir.join("stuck.status");
        rustix::fs::mkfifoat(CWD, &fifo, Mode::from_raw_mode(0o600)).unwrap();
        let status = pipe::OpenOptions::new().open_receiver(&fifo).unwrap();
        let child = Command::new("sh")
            .args(["-c", "exec 3>\"$1\"; exec sleep 60", "sh"])
            .arg(&fifo)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        (status, child)
    }

    /// The #145 review: `kill_all` reaches a spawn whose launcher has not
    /// reported yet, both when the flag is already set and when it is set
    /// while the helper waits for the status. The spawn fails at step
    /// `killed` at once (not after `LAUNCH_TIMEOUT`, not after `execve`),
    /// and the launcher, still unreaped, is killed through `launch_failed`
    /// as `supervise` does.
    #[tokio::test]
    async fn kill_all_reaches_a_launcher_that_has_not_reported() {
        let dir = std::env::temp_dir().join(format!("andromeda-kill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for set_before in [true, false] {
            let (status, mut child) = stuck_launcher(&dir);
            let kill = watch::Sender::new(set_before);
            let mut killed = kill.subscribe();
            let marker = tokio::spawn(async move {
                // Mark it while `read_status` waits (the stand-in never
                // writes, so the wait would otherwise last 10 s).
                tokio::task::yield_now().await;
                kill.send_replace(true);
                kill
            });
            let outcome = tokio::time::timeout(
                Duration::from_secs(3),
                read_status(&status, &mut child, &mut killed),
            )
            .await
            .expect("read_status did not watch the kill flag");
            let _kill = marker.await.unwrap();
            let Launch::Failed(failure, None) = outcome else {
                panic!("the launch did not fail before reporting");
            };
            assert_eq!(failure.step, "killed");
            let pid = child.id().unwrap();
            let at = Placement { pid, cgroup: None };
            let failed = launch_failed(&mut child, SpawnId::new(), &at, failure, None).await;
            assert_eq!(failed.step, "killed");
            assert_eq!(failed.exit_code, 125);
            let status = child
                .try_wait()
                .unwrap()
                .expect("the launcher was not reaped");
            assert_eq!(status.signal(), Some(9));
            std::fs::remove_file(dir.join("stuck.status")).unwrap();
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
