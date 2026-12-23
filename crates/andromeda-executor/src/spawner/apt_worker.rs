//! The apt worker (T06 §4.4.2, §4.4.3): `andromeda-sandbox apt-worker`.
//!
//! The helper starts it before narrowing its own capabilities, with one end
//! of a socket pair as standard input. The worker keeps the five
//! package-manager capabilities and `SETPCAP` in its permitted and bounding
//! sets and raises them to effective only for a snapshot, a check or a
//! restore. It talks only to the helper, accepts only `run`, `selfcheck`
//! and `signal`, and runs one apt run at a time, from the snapshot to the
//! check. Each phase is a launcher in root mode (`run --apt`).
//!
//! When the environment grants `SYS_ADMIN`, the worker keeps it (permitted
//! and bounding, never effective) and decides at its first good selfcheck
//! whether the channel's integrity anchors are `read_only` (every phase in
//! a mount and PID namespace, T06-18) or stay `detection` only.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::Duration;

use andromeda_core::{Executable, Paths};
use rustix::fs::{CWD, Mode};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};

use super::apt::{FromWorker, ToWorker};
use super::caps;
use super::codec::{read_frame, write_frame};
use super::config::SpawnerConfig;
use super::process::{self, Launch, Placement};
use crate::launcher::selfcheck::{self, SelfcheckArgs, SelfcheckReport};
use crate::package::blocked::BlockedScan;
use crate::package::integrity::{self, Anchors};
use crate::package::journal::{self, Journal, Pending, PolicyOriginal, Withdrawal};
use crate::package::preflight::{self, Protected};
use crate::package::{
    self, APT_CAPS, APT_GET, ARCHIVES, AptResolved, AptSpec, DPKG_DEB, POLICY_RC_D,
    READ_ONLY_ANCHORS, inventory,
};
use crate::profile::{DenySet, deny_set};
use crate::proto::{
    AnchorMode, AppliedMountNs, AptDone, AptOperation, AptOutcome, AptPhase, AptPhaseStarted,
    AptRequest, ChannelWithdrawn, Direction, ExitUsage, Frame, IntegrityFinding, PreflightFinding,
    Signal, SignalTarget, SpawnId, SpawnLimits,
};

/// The `/etc` anchors whose content a snapshot keeps (T06 §4.4.3).
pub const ETC_ANCHORS: [&str; 5] = [
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/apt",
    "/etc/ld.so.preload",
    "/etc/pam.d",
];
/// Changes here are reported, not failed.
pub const AUDITED: [&str; 2] = ["/etc/ld.so.conf", "/etc/ld.so.conf.d"];
/// How much of a preflight listing is kept.
const MAX_LISTING: usize = 16 << 20;
/// How long the wall-clock backstop waits past `wall_seconds`.
const BACKSTOP_GRACE: Duration = Duration::from_secs(35);
/// How long leftovers of a phase may take to die.
const SETTLE: Duration = Duration::from_secs(5);
/// How long to read what a phase's pipes still hold once it exited.
const DRAIN: Duration = Duration::from_secs(2);
/// How long the selfcheck's process may take before it is killed.
const SELFCHECK_WALL: Duration = Duration::from_secs(20);
/// The longest the worker takes to answer a selfcheck, give or take its
/// own steps: the first one that passes runs a second time in the
/// namespace, to decide the mode.
pub(super) const SELFCHECK_WORST: Duration =
    Duration::from_secs(2 * (SELFCHECK_WALL.as_secs() + DRAIN.as_secs() + SETTLE.as_secs()));
/// The proxy port the selfcheck's plan allows (TCP discard).
const SELFCHECK_PORT: u16 = 9;

/// Everything the worker resolved from the deployment at startup.
struct Ctx {
    paths: Paths,
    socket: PathBuf,
    private_dir: PathBuf,
    apt_root: PathBuf,
    anchors: Anchors,
    protected: Protected,
    exclude: Vec<PathBuf>,
    exclude_strict: Vec<PathBuf>,
    inventory_skip: Vec<PathBuf>,
    standing: Standing,
    /// The deployment's own anchors bound read-only under the namespace:
    /// its configuration and library directories and its executables.
    read_only: Vec<PathBuf>,
    /// `SYS_ADMIN` was granted and is kept (T06-18 D1 (a)).
    namespace: bool,
    /// The anchors' protection, decided at the first selfcheck that
    /// passes; the same for every phase of the worker's life.
    anchor_mode: Option<AnchorMode>,
}

/// The journal and the standing withdrawal: what outlives a worker
/// (§4.4.3).
struct Standing {
    /// `[spawner] state_dir`.
    state_dir: PathBuf,
    journal: Option<Journal>,
    /// No more runs until an operator clears `withdrawn.json`.
    withdrawn: Option<Withdrawal>,
}

/// The TMPDIR root of the apt channel: a sibling of the helper's private
/// directory, root-only, on the same file system, and not inside any tree
/// a tool can write or any excluded tree.
#[must_use]
pub fn apt_root(private_dir: &Path) -> PathBuf {
    let name = private_dir
        .file_name()
        .map_or_else(|| "spawner".into(), |n| n.to_string_lossy().into_owned());
    private_dir.with_file_name(format!("{name}-apt"))
}

fn resolve(config: &SpawnerConfig) -> Result<Ctx, String> {
    let paths = config.paths.clone();
    let private_dir = paths
        .spawner_private_dir()
        .ok_or("this layout has no spawner directory")?
        .to_owned();
    let mut workspaces = vec![paths.workspace()];
    workspaces.extend(paths.workspace_aliases());
    let binaries: Vec<PathBuf> = [
        Executable::Andromeda,
        Executable::Andromedad,
        Executable::Sandbox,
        Executable::Init,
    ]
    .into_iter()
    .filter_map(|e| paths.bin(e))
    .collect();
    let mut bin_dirs: Vec<PathBuf> = binaries
        .iter()
        .filter_map(|b| b.parent().map(Path::to_path_buf))
        .collect();
    bin_dirs.sort();
    bin_dirs.dedup();
    let config_dir = paths.config_dir().to_owned();
    let mut restorable: Vec<PathBuf> = ETC_ANCHORS.iter().map(PathBuf::from).collect();
    restorable.push(config_dir.clone());
    let mut detect_only = vec![paths.lib_dir().to_owned()];
    detect_only.extend(binaries.iter().cloned());
    let mut read_only = vec![config_dir.clone(), paths.lib_dir().to_owned()];
    read_only.extend(binaries);
    let mut protected_groups = BTreeSet::new();
    for name in [
        &config.accounts.kernel,
        &config.accounts.harness,
        &config.accounts.tool,
        &config.accounts.operators_group,
    ] {
        protected_groups.insert(name.clone());
    }
    let home = paths.home().to_owned();
    let anchors = Anchors {
        restorable: restorable.clone(),
        detect_only,
        audited: AUDITED.iter().map(PathBuf::from).collect(),
        state_root: Some(home.clone()),
        state_recursive: vec![
            paths.kernel_dir(),
            paths.generations_dir(),
            paths.logs_dir(),
        ],
        protected_groups,
        account_dir: None,
        max_nodes: None,
    };
    let mut andromeda = vec![paths.lib_dir().to_owned(), home.clone()];
    andromeda.extend(workspaces.iter().cloned());
    // The journal is root's alone: no plan may read or write it.
    let mut exclude = vec![home.clone(), config.state_dir.clone()];
    exclude.extend(workspaces.iter().cloned());
    exclude.extend(
        deny_set(DenySet::KernelPrivate, &paths)
            .into_iter()
            .map(|r| r.path)
            .filter(|p| *p != config_dir),
    );
    exclude.sort();
    exclude.dedup();
    let mut inventory_skip = vec![home, PathBuf::from("/var/tmp")];
    inventory_skip.extend(workspaces);
    Ok(Ctx {
        socket: config.socket.clone(),
        apt_root: apt_root(&private_dir),
        private_dir,
        anchors,
        protected: Protected {
            anchors: restorable,
            andromeda,
            bin_dirs,
            merged: preflight::merged_usr(),
        },
        exclude,
        exclude_strict: vec![config_dir],
        inventory_skip,
        paths,
        standing: Standing {
            state_dir: config.state_dir.clone(),
            journal: None,
            withdrawn: None,
        },
        read_only,
        namespace: false,
        anchor_mode: None,
    })
}

/// A root-owned 0700 directory, made if absent, refused if anything else.
fn private_directory(dir: &Path) -> Result<(), String> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
        Err(err) => return Err(format!("{}: {err}", dir.display())),
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.is_dir() || meta.uid() != 0 || meta.permissions().mode() & 0o777 != 0o700 {
        return Err(format!(
            "{} must be a root-owned directory with mode 0700",
            dir.display()
        ));
    }
    Ok(())
}

/// Why the channel cannot run here, if it cannot (T06 §4.4.3, fail closed).
fn problems() -> Vec<String> {
    let mut out = Vec::new();
    for program in [APT_GET, DPKG_DEB] {
        match std::fs::metadata(program) {
            Ok(m) if m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 => {}
            Ok(_) => out.push(format!(
                "{program} is not a root-owned file nobody else can write"
            )),
            Err(err) => out.push(format!("{program}: {err}")),
        }
    }
    match crate::launcher::landlock::probe_abi() {
        Some(abi) if abi >= 4 => {}
        Some(abi) => out.push(format!("Landlock ABI {abi} has no TCP rule (needs 4)")),
        None => out.push("no Landlock".into()),
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    if !status.lines().any(|l| l.starts_with("Seccomp:")) {
        out.push("no seccomp".into());
    }
    out
}

/// Entry point of `andromeda-sandbox apt-worker --config <path>`.
pub fn main(config_path: &Path) -> ExitCode {
    if !rustix::process::geteuid().is_root() {
        eprintln!("andromeda-sandbox apt-worker: must run as root");
        return ExitCode::from(1);
    }
    // First of all: the worker's own narrowing.
    let namespace = match caps::narrow_apt_worker() {
        Ok(namespace) => namespace,
        Err(err) => {
            eprintln!("andromeda-sandbox apt-worker: capabilities: {err}");
            return ExitCode::from(1);
        }
    };
    let _ = rustix::thread::set_no_new_privs(true);
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    rustix::process::umask(Mode::from_raw_mode(0o077));
    let ctx = std::fs::read_to_string(config_path)
        .map_err(|err| format!("{}: {err}", config_path.display()))
        .and_then(|text| {
            let layout = andromeda_core::install_layout().ok_or("no install layout")?;
            SpawnerConfig::parse(&text, &layout).map_err(|err| err.to_string())
        })
        .and_then(|config| resolve(&config));
    let mut ctx = match ctx {
        Ok(ctx) => ctx,
        Err(err) => {
            eprintln!("andromeda-sandbox apt-worker: {err}");
            return ExitCode::from(1);
        }
    };
    ctx.namespace = namespace;
    let link = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(std::os::unix::net::UnixStream::from)
        .and_then(|s| s.set_nonblocking(true).map(|()| s));
    let link = match link {
        Ok(link) => link,
        Err(err) => {
            eprintln!(
                "andromeda-sandbox apt-worker: standard input is not the helper's socket: {err}"
            );
            return ExitCode::from(1);
        }
    };
    let mut problems = problems();
    if let Err(err) = private_directory(&ctx.apt_root) {
        problems.push(err);
    }
    let standing = &mut ctx.standing;
    match Journal::open(&standing.state_dir) {
        Ok(journal) => standing.journal = Some(journal),
        Err(err) => {
            problems.push(format!("journal {}: {err}", standing.state_dir.display()));
            // There, but not ours, not private, or in a parent others can
            // change: an unfinished run's journal or a standing withdrawal
            // in it can no longer be told from a forgery, and a root
            // process of the channel can chmod it (#187 re-review).
            if std::fs::symlink_metadata(&standing.state_dir).is_ok() {
                standing.withdrawn = Some(Withdrawal {
                    reason: ChannelWithdrawn::IntegrityUnknown,
                    run: None,
                    detail: format!(
                        "the journal directory {} cannot be trusted: {err}",
                        standing.state_dir.display()
                    ),
                    at: chrono::Utc::now(),
                });
            }
        }
    }
    // A maintainer script's orphans (double fork, `setsid`) stay below the
    // worker, which can then find and kill them without a cgroup (#187).
    if let Err(err) = rustix::process::set_child_subreaper(Some(rustix::process::getpid())) {
        problems.push(format!("child subreaper: {err}"));
    }
    recover(&mut ctx.standing);
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::from(1);
    };
    runtime.block_on(async move {
        let Ok(link) = tokio::net::UnixStream::from_std(link) else {
            return ExitCode::from(1);
        };
        serve(&mut ctx, link, problems).await;
        ExitCode::SUCCESS
    })
}

/// Messages from the helper, read by their own task so a frame is never
/// lost to a cancelled read.
async fn serve(ctx: &mut Ctx, link: tokio::net::UnixStream, problems: Vec<String>) {
    let (mut reader, mut writer) = link.into_split();
    let (out, mut out_rx) = mpsc::channel::<Frame>(8);
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if write_frame(&mut writer, &frame, Direction::ToClient)
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let (inbox_tx, mut inbox) = mpsc::channel::<ToWorker>(8);
    tokio::spawn(async move {
        loop {
            let message = match read_frame(&mut reader, Direction::ToHelper).await {
                Ok(Some(Frame::Control(text))) => serde_json::from_str::<ToWorker>(&text),
                _ => break,
            };
            let Ok(message) = message else { break };
            if inbox_tx.send(message).await.is_err() {
                break;
            }
        }
    });
    let ready = FromWorker::Ready {
        problems: problems.clone(),
        withdrawn: ctx
            .standing
            .withdrawn
            .as_ref()
            .map(|w| (w.reason, w.detail.clone())),
    };
    send(&out, &ready).await;
    while let Some(message) = inbox.recv().await {
        match message {
            ToWorker::Run {
                request,
                cgroup_dir,
            } => {
                let done = if problems.is_empty() {
                    run(ctx, &request, cgroup_dir, &mut inbox, &out).await
                } else {
                    failed_before_start(&request, problems.join("; "))
                };
                if let Some(w) = &ctx.standing.withdrawn {
                    send(
                        &out,
                        &FromWorker::Withdrawn {
                            reason: w.reason,
                            detail: w.detail.clone(),
                        },
                    )
                    .await;
                }
                send(&out, &FromWorker::Done(Box::new(done))).await;
            }
            ToWorker::Selfcheck { seccomp_base } => {
                let result = if problems.is_empty() {
                    selfcheck(ctx, seccomp_base, &mut inbox, &out).await
                } else {
                    Err(problems.join("; "))
                };
                let anchors = ctx.anchor_mode.unwrap_or_default();
                send(&out, &FromWorker::Selfcheck { result, anchors }).await;
            }
            ToWorker::Signal { .. } => {}
        }
    }
    drop(out);
    let _ = writer_task.await;
}

async fn send(out: &mpsc::Sender<Frame>, message: &FromWorker) {
    if let Ok(text) = serde_json::to_string(message) {
        let _ = out.send(Frame::Control(text)).await;
    }
}

fn empty_usage() -> ExitUsage {
    ExitUsage {
        cpu_user_ms: None,
        cpu_sys_ms: None,
        memory_peak_bytes: None,
    }
}

fn failed_before_start(request: &AptRequest, error: String) -> AptDone {
    AptDone {
        spawn_id: request.spawn_id,
        outcome: AptOutcome::Failed,
        phase: None,
        exit_code: None,
        signal: None,
        usage: empty_usage(),
        oom_kill: false,
        leftovers_killed: 0,
        backstop: false,
        refused: Vec::new(),
        integrity: Vec::new(),
        audited: Vec::new(),
        new_privileged: Vec::new(),
        inventory_truncated: false,
        read_only_anchor: Vec::new(),
        error: Some(error),
    }
}

/// Raise the worker's effective set for `f`, lower it again after.
fn raised<T>(f: impl FnOnce() -> T) -> T {
    let _ = caps::set_effective(caps::APT_WORKER_RAISED);
    let value = f();
    let _ = caps::set_effective(rustix::thread::CapabilitySet::empty());
    value
}

/// Withdraw the channel until an operator clears it, across restarts.
/// `true` once `withdrawn.json` is on disk: only then may a run's journal
/// go (#187 re-review: a failed write, ENOSPC from a script say, used to
/// lose both and bring the channel back at the next start).
fn withdraw(
    standing: &mut Standing,
    reason: ChannelWithdrawn,
    run: Option<SpawnId>,
    detail: String,
) -> bool {
    eprintln!("andromeda-sandbox apt-worker: the channel is withdrawn ({reason}): {detail}");
    let withdrawal = Withdrawal {
        reason,
        run,
        detail,
        at: chrono::Utc::now(),
    };
    let kept = standing
        .journal
        .as_ref()
        .ok_or_else(|| "no journal to keep the withdrawal in".to_owned())
        .and_then(|j| {
            j.withdraw(&withdrawal)
                .map(|()| j.withdrawn_path())
                .map_err(|err| format!("cannot keep the withdrawal: {err}"))
        });
    let durable = kept.is_ok();
    match kept {
        Ok(path) => eprintln!(
            "andromeda-sandbox apt-worker: an operator clears it by removing {}",
            path.display()
        ),
        Err(err) => eprintln!("andromeda-sandbox apt-worker: {err}"),
    }
    standing.withdrawn = Some(withdrawal);
    durable
}

/// A run a previous worker did not finish (§4.4.3, the owner's decision
/// on the #187 review), and a run held for the operator. Nothing is
/// restored while the run's processes may still be alive (#187
/// re-review): they could swap a path for a symlink under the restore.
/// With a cgroup they are killed and waited for; without one the run is
/// held and the channel withdrawn as `integrity_unknown` until an operator
/// removes `withdrawn.json`, their word that those processes are gone. A
/// journal goes only once its withdrawal, if any, is on disk.
fn recover(standing: &mut Standing) {
    let Some(j) = &standing.journal else { return };
    standing.withdrawn = j.withdrawn();
    if standing.withdrawn.is_none()
        && let Some(held) = j.held()
    {
        recover_held(standing, held);
    }
    let Some(pending) = standing.journal.as_ref().and_then(Journal::pending) else {
        return;
    };
    let (finding, keep_for_operator) = match pending {
        Err(err) => (
            Some((
                ChannelWithdrawn::IntegrityUnknown,
                None,
                format!("the journal of an interrupted run cannot be used: {err}"),
            )),
            false,
        ),
        Ok(p) if !stop_leftovers(p.cgroup_dir.as_deref()) => (
            Some((
                ChannelWithdrawn::IntegrityUnknown,
                Some(p.run),
                format!(
                    "processes of the interrupted run {} may still run (no cgroup to stop them), \
                     so nothing was restored; once they are gone (a reboot ends them), removing \
                     the withdrawal restores from the held journal at the next start",
                    p.run
                ),
            )),
            true,
        ),
        Ok(p) => (
            restore_run(&p).then(|| {
                (
                    ChannelWithdrawn::Integrity,
                    Some(p.run),
                    format!(
                        "a protected path changed in the interrupted run {} and could not be restored",
                        p.run
                    ),
                )
            }),
            false,
        ),
    };
    let durable =
        finding.is_none_or(|(reason, run, detail)| withdraw(standing, reason, run, detail));
    if !durable {
        // The next start decides again from the same journal.
        return;
    }
    if let Some(j) = &standing.journal {
        let kept = if keep_for_operator {
            j.hold()
        } else {
            j.finish()
        };
        if let Err(err) = kept {
            eprintln!("andromeda-sandbox apt-worker: journal: {err}");
        }
    }
}

/// A held run, once the operator cleared its withdrawal.
fn recover_held(standing: &mut Standing, held: Result<Pending, String>) {
    // The operator's word covers processes nothing can find; a cgroup
    // the held run still names is emptied and checked all the same
    // (#187 re-review).
    let (finding, release) = match held {
        Err(err) => (
            Some((
                ChannelWithdrawn::IntegrityUnknown,
                None,
                format!("the held journal cannot be used: {err}"),
            )),
            true,
        ),
        Ok(p) if p.cgroup_dir.is_some() && !stop_leftovers(p.cgroup_dir.as_deref()) => (
            Some((
                ChannelWithdrawn::IntegrityUnknown,
                Some(p.run),
                format!(
                    "processes of the held run {} are still in its cgroup, so nothing was restored",
                    p.run
                ),
            )),
            false,
        ),
        Ok(p) => (
            restore_run(&p).then(|| {
                (
                    ChannelWithdrawn::Integrity,
                    Some(p.run),
                    format!(
                        "a protected path changed in the held run {} and could not be restored",
                        p.run
                    ),
                )
            }),
            true,
        ),
    };
    let durable =
        finding.is_none_or(|(reason, run, detail)| withdraw(standing, reason, run, detail));
    if durable
        && release
        && let Some(j) = &standing.journal
        && let Err(err) = j.release()
    {
        eprintln!("andromeda-sandbox apt-worker: journal: {err}");
    }
}

/// Check and restore an interrupted run from its journal, its processes
/// known to be gone, and put its `policy-rc.d` back. `true` when something
/// could not be put back.
fn restore_run(p: &Pending) -> bool {
    let report = raised(|| p.snapshot.check_and_restore());
    for f in &report.findings {
        eprintln!(
            "andromeda-sandbox apt-worker: interrupted run {}: {} {} (restored: {})",
            p.run, f.path, f.change, f.restored
        );
    }
    let policy = put_back_policy(&p.policy_rc_d);
    if !policy {
        eprintln!(
            "andromeda-sandbox apt-worker: interrupted run {}: {POLICY_RC_D} could not be put back",
            p.run
        );
    }
    report.unrestorable || !policy
}

/// Kill what is left in an interrupted run's cgroup and wait for it to
/// empty. A cgroup the helper already removed was emptied first; without
/// one, nothing can be known.
fn stop_leftovers(cgroup_dir: Option<&Path>) -> bool {
    let Some(dir) = cgroup_dir else { return false };
    if !dir.exists() {
        return true;
    }
    let _ = std::fs::write(dir.join("cgroup.kill"), "1");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !emptied(dir) {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// The cgroup is known to be empty, or gone. An unreadable
/// `cgroup.events` is neither (#187 re-review: it read as empty).
fn emptied(dir: &Path) -> bool {
    super::cgroup::populated_known(dir) == Some(false) || !dir.exists()
}

/// Every process below the worker, zombies included. With the worker as
/// child subreaper, orphans stay below it (#187 review: a double fork and
/// `setsid` escaped the process-group sweep).
fn descendants() -> Vec<u32> {
    let mut parent = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        // `pid (comm) state ppid …`; comm may hold spaces and parentheses.
        let Some(up) = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|p| p.parse::<u32>().ok())
        else {
            continue;
        };
        parent.insert(pid, up);
    }
    let mut out = Vec::new();
    let mut frontier = vec![std::process::id()];
    while let Some(p) = frontier.pop() {
        for (&child, _) in parent.iter().filter(|&(_, &pp)| pp == p) {
            out.push(child);
            frontier.push(child);
        }
    }
    out
}

/// Kill every descendant and reap the ones that became the worker's.
fn sweep_descendants() {
    for pid in descendants() {
        if let Some(pid) = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
    // `wait`, not `waitpid(None)`: that is `wait4(0)`, the caller's own
    // process group only, and a maintainer script's orphans are in apt's.
    while let Ok(Some(_)) = rustix::process::wait(rustix::process::WaitOptions::NOHANG) {}
}

/// What one run has to remember between phases.
#[allow(clippy::struct_excessive_bools)] // independent facts about one run
struct RunState {
    /// Processes of a phase survived it: the check cannot be trusted.
    unsettled: bool,
    killed: bool,
    backstop: bool,
    failed: bool,
    phase: Option<AptPhase>,
    exit_code: Option<i32>,
    signal: Option<String>,
    leftovers: u32,
    refused: Vec<PreflightFinding>,
    error: Option<String>,
    /// What the phases' forwarded output says about the read-only anchors
    /// (D4); only under `read_only`.
    blocked: Option<BlockedScan>,
}

impl RunState {
    fn new(blocked: Option<BlockedScan>) -> Self {
        Self {
            unsettled: false,
            killed: false,
            backstop: false,
            failed: false,
            phase: None,
            exit_code: None,
            signal: None,
            leftovers: 0,
            refused: Vec::new(),
            error: None,
            blocked,
        }
    }

    /// Forwarded output of stream 0 (standard output) or 1 (standard error).
    fn saw(&mut self, stream: usize, bytes: &[u8]) {
        if let Some(scan) = &mut self.blocked {
            scan.push(stream, bytes);
        }
    }
}

/// One apt run, from the snapshot to the check.
#[allow(clippy::too_many_lines)] // the phases of §4.4.3 in order, then the check
async fn run(
    ctx: &mut Ctx,
    request: &AptRequest,
    cgroup_dir: Option<PathBuf>,
    inbox: &mut mpsc::Receiver<ToWorker>,
    out: &mpsc::Sender<Frame>,
) -> AptDone {
    if let Some(w) = &ctx.standing.withdrawn {
        return failed_before_start(
            request,
            format!("the channel is withdrawn ({}): {}", w.reason, w.detail),
        );
    }
    if let Err(err) = request.validate_shape() {
        return failed_before_start(request, err.to_string());
    }
    let anchors = ctx.anchor_mode.unwrap_or_default();
    // A bind covers a path, not a file: another name of an anchor's file,
    // or a link in an anchor to a path outside them, would be a writable
    // alias (T06-18).
    if anchors == AnchorMode::ReadOnly
        && let Some(why) = raised(|| anchor_alias(&ctx.read_only))
    {
        return failed_before_start(request, format!("integrity: {why}"));
    }
    // An anchor that does not exist is not bound (a bind needs a mount
    // point), and `/etc/ld.so.preload` matters most: ld.so reads it for
    // every program started on the host while the run goes on. Under
    // `read_only` it is made empty, root's, 0644 before the snapshot, so it
    // is bound like the others (#262 review; T12 ships it from then on).
    if anchors == AnchorMode::ReadOnly
        && let Err(err) = raised(ensure_empty_preload)
    {
        return failed_before_start(request, format!("{LD_SO_PRELOAD}: {err}"));
    }
    let tmpdir = ctx.apt_root.join(format!("tmp-{}", request.spawn_id));
    if let Err(err) = std::fs::DirBuilder::new().mode(0o700).create(&tmpdir) {
        return failed_before_start(request, format!("{}: {err}", tmpdir.display()));
    }
    let deadline = tokio::time::Instant::now()
        + Duration::from_secs(u64::from(request.limits.wall_seconds))
        + BACKSTOP_GRACE;
    let snapshot = raised(|| integrity::snapshot(&ctx.anchors));
    let snapshot = match snapshot {
        Ok(snapshot) => snapshot,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&tmpdir);
            return failed_before_start(request, format!("snapshot: {err}"));
        }
    };
    let roots = inventory::roots();
    let before = raised(|| inventory::take(&roots, &ctx.inventory_skip));
    let mut journaled = false;
    // Every anchor the launcher binds: the system's and the deployment's.
    let mut st = RunState::new((anchors == AnchorMode::ReadOnly).then(|| {
        BlockedScan::new(
            READ_ONLY_ANCHORS
                .iter()
                .map(PathBuf::from)
                .chain(ctx.read_only.iter().cloned()),
        )
    }));
    let mut policy = None;
    let phases: &[AptPhase] = match request.operation {
        AptOperation::Update => &[AptPhase::Update],
        AptOperation::Install => &[AptPhase::Download, AptPhase::Preflight, AptPhase::Install],
        AptOperation::Remove => &[AptPhase::Remove],
    };
    let launcher = Launcher {
        ctx,
        request,
        cgroup_dir: cgroup_dir.as_deref(),
        tmpdir: &tmpdir,
        deadline,
        anchors,
        ro_probe: None,
    };
    for phase in phases {
        // An unsettled phase ends the run: the next must not start while
        // the last one's processes may still live (#187 re-review).
        if st.killed || st.failed || st.unsettled || !st.refused.is_empty() {
            break;
        }
        match phase {
            AptPhase::Download => clear_archives(),
            AptPhase::Preflight => {
                preflight_all(&launcher, &mut st, inbox, out).await;
                continue;
            }
            AptPhase::Install | AptPhase::Remove => {
                // Archives of earlier runs go before a remove: one that
                // preflight refused must not come in through its solver.
                if *phase == AptPhase::Remove {
                    clear_archives();
                }
                // From here on protected files may change: the journal
                // first, so that a worker that dies leaves what the next
                // one needs to check and restore (§4.4.3).
                let original = match PolicyRcD::original() {
                    Ok(original) => original,
                    Err(err) => {
                        st.failed = true;
                        st.error = Some(format!("{POLICY_RC_D}: {err}"));
                        break;
                    }
                };
                let begun = launcher.ctx.standing.journal.as_ref().map(|j| {
                    j.begin(&journal::Begin {
                        run: request.spawn_id,
                        operation: request.operation,
                        cgroup_dir: cgroup_dir.as_deref(),
                        snapshot: &snapshot,
                        policy_rc_d: &original,
                    })
                });
                match begun {
                    Some(Ok(())) => journaled = true,
                    Some(Err(err)) => {
                        st.failed = true;
                        st.error = Some(format!("journal: {err}"));
                        break;
                    }
                    None => {
                        st.failed = true;
                        st.error = Some("no journal".into());
                        break;
                    }
                }
                match PolicyRcD::install(original) {
                    Ok(installed) => policy = Some(installed),
                    Err(err) => {
                        st.failed = true;
                        st.error = Some(format!("{POLICY_RC_D}: {err}"));
                        break;
                    }
                }
            }
            _ => {}
        }
        let result = launcher
            .phase(*phase, None, None, &mut st, inbox, out)
            .await;
        if result.is_none() {
            break;
        }
    }
    let report = conclude(
        &mut ctx.standing,
        &Ended {
            run: request.spawn_id,
            unsettled: st.unsettled,
            journaled,
        },
        &snapshot,
        policy,
    );
    let after = raised(|| inventory::take(&roots, &ctx.inventory_skip));
    let _ = std::fs::remove_dir_all(&tmpdir);
    let integrity = report.findings;
    let (usage, oom_kill) = cgroup_dir
        .as_deref()
        .map_or_else(|| (empty_usage(), false), super::cgroup::usage);
    let outcome = if st.unsettled {
        AptOutcome::IntegrityUnknown
    } else if !integrity.is_empty() {
        AptOutcome::Integrity
    } else if st.killed {
        AptOutcome::Killed
    } else if !st.refused.is_empty() {
        AptOutcome::Refused
    } else if st.failed {
        AptOutcome::Failed
    } else {
        AptOutcome::Succeeded
    };
    AptDone {
        spawn_id: request.spawn_id,
        outcome,
        phase: st.phase,
        exit_code: st.exit_code,
        signal: st.signal,
        usage,
        oom_kill,
        leftovers_killed: st.leftovers,
        backstop: st.backstop,
        refused: st.refused,
        integrity,
        audited: report.audited,
        new_privileged: after.new_since(&before),
        inventory_truncated: before.truncated || after.truncated,
        read_only_anchor: st.blocked.map(BlockedScan::finish).unwrap_or_default(),
        error: st.error,
    }
}

/// The ld.so preload list (an anchor, [`READ_ONLY_ANCHORS`]).
const LD_SO_PRELOAD: &str = "/etc/ld.so.preload";

/// Create [`LD_SO_PRELOAD`] empty, `root:root` 0644, unless something is
/// there already (a file the snapshot and the bind then cover, or a
/// symbolic link, which the launcher refuses as an anchor).
fn ensure_empty_preload() -> std::io::Result<()> {
    use rustix::fs::{Gid, OFlags, Uid};
    match std::fs::symlink_metadata(LD_SO_PRELOAD) {
        Ok(_) => return Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let fd = rustix::fs::open(
        LD_SO_PRELOAD,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )?;
    // The worker's umask is 077.
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o644))?;
    rustix::fs::fchown(&fd, Some(Uid::ROOT), Some(Gid::ROOT))?;
    Ok(())
}

/// How a run's phases ended, as far as its end needs to know.
struct Ended {
    run: SpawnId,
    /// Some of its processes may still be alive.
    unsettled: bool,
    /// Its journal was written (it reached a system-writing phase).
    journaled: bool,
}

/// The end of a run (§4.4.3). Unless its processes may still be alive, put
/// `policy-rc.d` back and check and restore from the snapshot (#187
/// re-review: they could swap a path for a symlink under the restore).
/// Check the journal's directory. Withdraw the channel if needed, and drop
/// the journal, or hold it for the operator, only once that withdrawal is
/// on disk. Returns the report with every finding.
fn conclude(
    standing: &mut Standing,
    ended: &Ended,
    snapshot: &integrity::Snapshot,
    policy: Option<PolicyRcD>,
) -> integrity::Report {
    let mut report = if ended.unsettled {
        // `policy-rc.d` stays the run's until the held journal restores it.
        integrity::Report::default()
    } else {
        let policy = policy.and_then(PolicyRcD::finish);
        let mut report = raised(|| snapshot.check_and_restore());
        report.findings.extend(policy);
        report
    };
    let unrestorable = report.unrestorable || report.findings.iter().any(|f| !f.restored);
    // The journal's directory itself: chmod and chown are not Landlock's.
    let opened_up = match standing.journal.as_ref().map(Journal::check) {
        Some(Err(err)) => {
            report.findings.push(IntegrityFinding {
                path: standing.state_dir.display().to_string(),
                change: format!("owner or mode changed: {err}"),
                restored: false,
            });
            true
        }
        _ => false,
    };
    let withdrawal = if ended.unsettled && ended.journaled {
        Some((
            ChannelWithdrawn::IntegrityUnknown,
            "processes of the run could not all be stopped, so nothing was checked or restored; \
             once they are gone (a reboot ends them), removing the withdrawal restores from the \
             held journal at the next start",
        ))
    } else if ended.unsettled {
        Some((
            ChannelWithdrawn::IntegrityUnknown,
            "processes of the run could not all be stopped, so nothing was checked; the run had \
             no system-writing phase and left no journal",
        ))
    } else if opened_up {
        Some((
            ChannelWithdrawn::IntegrityUnknown,
            "the journal's directory was opened up during the run, so what it holds cannot be \
             trusted",
        ))
    } else if unrestorable {
        Some((
            ChannelWithdrawn::Integrity,
            "a protected path changed and could not be restored",
        ))
    } else {
        None
    };
    let durable = withdrawal.is_none_or(|(reason, detail)| {
        withdraw(
            standing,
            reason,
            Some(ended.run),
            format!("{detail} (run {})", ended.run),
        )
    });
    // The journal goes only once the withdrawal is on disk; otherwise the
    // next start checks the run again from it.
    if ended.journaled
        && durable
        && let Some(j) = &standing.journal
    {
        let kept = if ended.unsettled {
            j.hold()
        } else {
            j.finish()
        };
        if let Err(err) = kept {
            eprintln!("andromeda-sandbox apt-worker: journal: {err}");
        }
    }
    report
}

/// Why a read-only anchor cannot be trusted to its bind, if it cannot
/// (T06-18): a writable alias of a path below it, or a part that cannot be
/// checked. An alias is a regular file below it with more than one name (a
/// hard link), or a symbolic link below it that leads out of the bound
/// anchors: `/etc/apt/trusted.gpg.d/x.gpg` to `/usr/share/keyrings/x.gpg`
/// would let a run replace a key apt trusts. A part that cannot be checked
/// is an unreadable entry, or a tree deeper than [`ANCHOR_DEPTH`]. Fails
/// closed (#262 review: read errors and deep trees used to pass).
fn anchor_alias(own: &[PathBuf]) -> Option<String> {
    let anchors: Vec<PathBuf> = READ_ONLY_ANCHORS
        .iter()
        .map(PathBuf::from)
        .chain(own.iter().cloned())
        .collect();
    anchor_alias_in(&anchors)
}

fn anchor_alias_in(anchors: &[PathBuf]) -> Option<String> {
    fn walk(path: &Path, depth: usize, bound: &[&Path]) -> Option<String> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            // An anchor that does not exist is not bound; an entry gone
            // since its directory was read has no other name either.
            Err(err) if err.kind() == ErrorKind::NotFound => return None,
            Err(err) => return Some(format!("{} cannot be checked: {err}", path.display())),
        };
        if meta.file_type().is_symlink() {
            if depth == 0 {
                return Some(format!(
                    "the anchor {} is a symbolic link (a bind would follow it)",
                    path.display()
                ));
            }
            return link_leaves(path, bound).map(|why| {
                format!(
                    "{} is a symbolic link that {why}, which the read-only bind does not cover",
                    path.display()
                )
            });
        }
        if meta.is_file() && meta.nlink() > 1 {
            return Some(format!(
                "{} has another name (a hard link), which the read-only bind does not cover",
                path.display()
            ));
        }
        if !meta.is_dir() {
            return None;
        }
        if depth >= ANCHOR_DEPTH {
            return Some(format!("{} is nested too deep to check", path.display()));
        }
        let entries = std::fs::read_dir(path).and_then(|dir| {
            dir.map(|e| e.map(|e| e.path()))
                .collect::<std::io::Result<Vec<_>>>()
        });
        let mut entries = match entries {
            Ok(entries) => entries,
            Err(err) => return Some(format!("{} cannot be checked: {err}", path.display())),
        };
        entries.sort();
        entries.iter().find_map(|e| walk(e, depth + 1, bound))
    }
    // Only an anchor that exists is bound: a link into one that does not
    // leads to a path the run can create.
    let bound: Vec<&Path> = anchors
        .iter()
        .map(PathBuf::as_path)
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink()))
        .collect();
    anchors.iter().find_map(|p| walk(p, 0, &bound))
}

/// Why the symbolic link `link`, below a bound anchor, is not confined to
/// the bound anchors, if it is not. It is followed as the kernel would,
/// and checked at every step: each path it passes through is in a bound
/// anchor, where nothing changes during a run, or above one that the run
/// cannot rename (the anchors' own premise: the host reads them by those
/// paths), and is not a link outside the anchors; where it ends is in a
/// bound anchor. A run cannot rename `/` or what is in it (`/` is not
/// writable); deeper directories above an anchor (`/usr/lib`) it can (T06
/// §4.4.3), so a link passes through one only if it is below it itself and
/// shares that weakness already (#291 review: a link from `/etc/apt/x`
/// into the kernel's install root below `/usr/lib` made the `/etc` anchor
/// as weak as `/usr`'s).
/// Links are followed, `link` included, at most [`LINK_HOPS`] of them.
fn link_leaves(link: &Path, bound: &[&Path]) -> Option<String> {
    enum Step {
        Root,
        Parent,
        Name(OsString),
    }
    /// `target`'s steps onto `left`, the first on top.
    fn push(target: &Path, left: &mut Vec<Step>) {
        let mut steps: Vec<Step> = target
            .components()
            .filter_map(|c| match c {
                Component::RootDir => Some(Step::Root),
                Component::ParentDir => Some(Step::Parent),
                Component::Normal(name) => Some(Step::Name(name.to_owned())),
                Component::CurDir | Component::Prefix(_) => None,
            })
            .collect();
        steps.reverse();
        left.extend(steps);
    }
    let inside = |p: &Path| bound.iter().any(|a| p.starts_with(a));
    let fixed = |p: &Path| p.parent().is_none_or(|up| up == Path::new("/")) || link.starts_with(p);
    let above = |p: &Path| fixed(p) && bound.iter().any(|a| a.starts_with(p));
    let mut at = link.parent().unwrap_or(Path::new("/")).to_path_buf();
    let mut left = Vec::new();
    match std::fs::read_link(link) {
        Ok(target) => push(&target, &mut left),
        Err(err) => return Some(format!("cannot be read: {err}")),
    }
    let mut hops = 1;
    while let Some(step) = left.pop() {
        match step {
            Step::Root => at = PathBuf::from("/"),
            Step::Parent => {
                at.pop();
            }
            Step::Name(name) => at.push(name),
        }
        if !inside(&at) && !above(&at) {
            return Some(format!(
                "leads through {}, outside the read-only anchors",
                at.display()
            ));
        }
        match std::fs::symlink_metadata(&at) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if !inside(&at) {
                    return Some(format!(
                        "leads through the symbolic link {}, outside the read-only anchors",
                        at.display()
                    ));
                }
                hops += 1;
                if hops > LINK_HOPS {
                    return Some("does not resolve (too many links)".into());
                }
                match std::fs::read_link(&at) {
                    Ok(next) => push(&next, &mut left),
                    Err(err) => {
                        return Some(format!("cannot be followed at {}: {err}", at.display()));
                    }
                }
                at.pop();
            }
            Ok(_) => {}
            // Nothing can be made there: a missing path in an anchor stays
            // missing, and above one the walk goes on only into an anchor.
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Some(format!("cannot be followed at {}: {err}", at.display()));
            }
        }
    }
    (!inside(&at)).then(|| format!("leads to {}, outside the read-only anchors", at.display()))
}

/// How many links [`link_leaves`] follows, as the kernel's `MAXSYMLINKS`.
const LINK_HOPS: usize = 40;

/// How deep [`anchor_alias`] walks an anchor; a deeper tree refuses the
/// run. `/etc/apt` and the deployment's directories are a few levels.
const ANCHOR_DEPTH: usize = 32;

/// Downloaded archives of earlier runs go first, so that every archive
/// present after `download` belongs to this run and is preflighted.
fn clear_archives() {
    let dir = Path::new(ARCHIVES);
    for sub in [dir.to_path_buf(), dir.join("partial")] {
        if let Ok(entries) = std::fs::read_dir(&sub) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "deb")
                    && entry
                        .file_type()
                        .is_ok_and(|t| t.is_file() || t.is_symlink())
                {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }
}

/// Every `.deb` in the archive directory, as regular files with apt's
/// names; anything else there fails the preflight closed.
fn archives() -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(ARCHIVES).map_err(|e| format!("{ARCHIVES}: {e}"))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(format!(
                "archive name {} is not UTF-8",
                name.to_string_lossy()
            ));
        };
        if Path::new(name).extension().is_none_or(|e| e != "deb") {
            continue;
        }
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if !kind.is_file() || !package::archive_name(name) {
            return Err(format!("{name} is not a plain archive"));
        }
        out.push(entry.path());
    }
    out.sort();
    Ok(out)
}

async fn preflight_all(
    launcher: &Launcher<'_>,
    st: &mut RunState,
    inbox: &mut mpsc::Receiver<ToWorker>,
    out: &mpsc::Sender<Frame>,
) {
    let archives = match archives() {
        Ok(list) if !list.is_empty() => list,
        Ok(_) => return,
        Err(err) => {
            st.failed = true;
            st.error = Some(format!("preflight: {err}"));
            return;
        }
    };
    for archive in archives {
        let mut listing = Vec::new();
        if launcher
            .phase(
                AptPhase::Preflight,
                Some(&archive),
                Some(&mut listing),
                st,
                inbox,
                out,
            )
            .await
            .is_none()
        {
            return;
        }
        let name = archive
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // A listing cut at the limit would leave its tail unchecked: an
        // anchor named there would pass (#187 review). Fail closed.
        if listing.len() >= MAX_LISTING {
            st.failed = true;
            st.error = Some(format!(
                "preflight of {name}: the listing exceeds {} MiB",
                MAX_LISTING >> 20
            ));
            return;
        }
        let entries = match preflight::parse(&String::from_utf8_lossy(&listing)) {
            Ok(entries) => entries,
            Err(err) => {
                st.failed = true;
                st.error = Some(format!("preflight of {name}: {err}"));
                return;
            }
        };
        let exists = |p: &Path| std::fs::symlink_metadata(p).is_ok();
        st.refused.extend(preflight::check(
            &name,
            &entries,
            &launcher.ctx.protected,
            &exists,
        ));
    }
    if !st.refused.is_empty() {
        st.error = Some(
            "preflight refused the packages; apply them through packages.toml's [[apt]] at the next start"
                .into(),
        );
    }
}

/// Launches phases of one run.
struct Launcher<'a> {
    ctx: &'a Ctx,
    request: &'a AptRequest,
    cgroup_dir: Option<&'a Path>,
    tmpdir: &'a Path,
    deadline: tokio::time::Instant,
    /// What every phase's launcher sets up (T06-18).
    anchors: AnchorMode,
    /// The read-only probe of a selfcheck in the namespace.
    ro_probe: Option<&'a Path>,
}

impl Launcher<'_> {
    fn spec(&self, phase: AptPhase, archive: Option<&Path>, selfcheck: Vec<String>) -> AptSpec {
        AptSpec {
            request: self.request.clone(),
            phase,
            resolved: AptResolved {
                launch_id: SpawnId::new(),
                cgroup_dir: self.cgroup_dir.map(Path::to_path_buf),
                tmpdir: self.tmpdir.to_path_buf(),
                exclude: self.ctx.exclude.clone(),
                exclude_strict: self.ctx.exclude_strict.clone(),
                archive: archive.map(Path::to_path_buf),
                selfcheck,
                anchors: self.anchors,
                ro_probe: self.ro_probe.map(Path::to_path_buf),
                read_only: if self.anchors == AnchorMode::ReadOnly {
                    self.ctx.read_only.clone()
                } else {
                    Vec::new()
                },
            },
        }
    }

    /// Run one phase. Returns `None` when the run must stop (the phase
    /// failed, exited non-zero or was killed); `capture` collects standard
    /// output instead of forwarding it.
    async fn phase(
        &self,
        phase: AptPhase,
        archive: Option<&Path>,
        capture: Option<&mut Vec<u8>>,
        st: &mut RunState,
        inbox: &mut mpsc::Receiver<ToWorker>,
        out: &mpsc::Sender<Frame>,
    ) -> Option<()> {
        let spec = self.spec(phase, archive, Vec::new());
        self.launch(spec, capture, st, inbox, out).await
    }

    #[allow(clippy::too_many_lines)] // start, status, supervise, settle: one phase
    async fn launch(
        &self,
        spec: AptSpec,
        mut capture: Option<&mut Vec<u8>>,
        st: &mut RunState,
        inbox: &mut mpsc::Receiver<ToWorker>,
        out: &mpsc::Sender<Frame>,
    ) -> Option<()> {
        let phase = spec.phase;
        st.phase = Some(phase);
        let id = spec.resolved.launch_id;
        let spec_path = self.ctx.private_dir.join(package::spec_file_name(&id));
        let status_path = self
            .ctx
            .private_dir
            .join(crate::launcher::spec::status_file_name(&id));
        let fail = |st: &mut RunState, message: String| {
            st.failed = true;
            st.error = Some(format!("{phase}: {message}"));
            None
        };
        let started = (|| -> Result<_, String> {
            process::write_spec(&spec_path, &spec).map_err(|e| e.to_string())?;
            rustix::fs::mkfifoat(CWD, &status_path, Mode::from_raw_mode(0o600))
                .map_err(|e| e.to_string())?;
            let status = tokio::net::unix::pipe::OpenOptions::new()
                .open_receiver(&status_path)
                .map_err(|e| e.to_string())?;
            // `/proc/self/exe`: this very binary, whatever happens to its
            // path while the channel runs.
            let child = Command::new("/proc/self/exe")
                .args(["run", "--apt", &id.to_string()])
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(false)
                .spawn()
                .map_err(|e| e.to_string())?;
            Ok((child, status))
        })();
        let (mut child, status) = match started {
            Ok(started) => started,
            Err(err) => {
                process::cleanup(&spec_path, &status_path);
                return fail(st, err);
            }
        };
        let pid = child.id().unwrap_or(0);
        let at = Placement {
            pid,
            cgroup: self.cgroup_dir.map(Path::to_path_buf),
        };
        let (killed_tx, mut killed_rx) = watch::channel(st.killed);
        let launch = {
            let reading = process::read_status(&status, &mut child, &mut killed_rx);
            tokio::pin!(reading);
            loop {
                tokio::select! {
                    launch = &mut reading => break launch,
                    message = inbox.recv() => match message {
                        Some(ToWorker::Signal { .. }) | None => {
                            st.killed = true;
                            let _ = killed_tx.send(true);
                        }
                        Some(_) => {}
                    },
                }
            }
        };
        drop(status);
        process::cleanup(&spec_path, &status_path);
        let digest = self.request.launch_digest().unwrap_or_default();
        let applied = match launch {
            Launch::Applied(applied)
                if applied.launch_digest == digest
                    && applied.spawn_id == self.request.spawn_id
                    && applied.uid == 0
                    && applied.caps == APT_CAPS
                    && applied.mount_ns
                        == (self.anchors == AnchorMode::ReadOnly)
                            .then(AppliedMountNs::read_only) =>
            {
                applied
            }
            Launch::Applied(_) => {
                self.settle(&at, &mut child, st).await;
                return fail(st, "the launcher applied something else".into());
            }
            Launch::Failed(failure, _) => {
                self.settle(&at, &mut child, st).await;
                if st.killed {
                    return None;
                }
                return fail(st, format!("{}: {}", failure.step, failure.message));
            }
        };
        send(
            out,
            &FromWorker::Phase(AptPhaseStarted {
                spawn_id: self.request.spawn_id,
                phase,
                pid,
                applied,
            }),
        )
        .await;

        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let mut out_buf = vec![0_u8; 16 * 1024];
        let mut err_buf = vec![0_u8; 16 * 1024];
        let status = loop {
            tokio::select! {
                read = process::read_some(&mut stdout, &mut out_buf) => match read {
                    Ok(n) if n > 0 => match capture.as_deref_mut() {
                        Some(buf) if buf.len() < MAX_LISTING => buf.extend_from_slice(&out_buf[..n]),
                        Some(_) => {}
                        None => {
                            st.saw(0, &out_buf[..n]);
                            let _ = out.send(Frame::Stdout(out_buf[..n].to_vec())).await;
                        }
                    },
                    _ => stdout = None,
                },
                read = process::read_some(&mut stderr, &mut err_buf) => match read {
                    Ok(n) if n > 0 => {
                        st.saw(1, &err_buf[..n]);
                        let _ = out.send(Frame::Stderr(err_buf[..n].to_vec())).await;
                    }
                    _ => stderr = None,
                },
                message = inbox.recv() => match message {
                    Some(ToWorker::Signal { signal }) => {
                        st.killed = true;
                        process::deliver(&at, signal, SignalTarget::Group);
                    }
                    None => {
                        st.killed = true;
                        process::deliver(&at, Signal::Kill, SignalTarget::Group);
                    }
                    Some(_) => {}
                },
                status = child.wait() => break status,
                () = tokio::time::sleep_until(self.deadline) => {
                    st.killed = true;
                    st.backstop = true;
                    process::deliver(&at, Signal::Kill, SignalTarget::Group);
                }
            }
        };
        // Bounded drain of what the pipes still hold.
        let drain = async {
            while stdout.is_some() || stderr.is_some() {
                tokio::select! {
                    read = process::read_some(&mut stdout, &mut out_buf) => match read {
                        Ok(n) if n > 0 => match capture.as_deref_mut() {
                            Some(buf) if buf.len() < MAX_LISTING => buf.extend_from_slice(&out_buf[..n]),
                            Some(_) => {}
                            None => {
                                st.saw(0, &out_buf[..n]);
                                let _ = out.send(Frame::Stdout(out_buf[..n].to_vec())).await;
                            }
                        },
                        _ => stdout = None,
                    },
                    read = process::read_some(&mut stderr, &mut err_buf) => match read {
                        Ok(n) if n > 0 => {
                            st.saw(1, &err_buf[..n]);
                            let _ = out.send(Frame::Stderr(err_buf[..n].to_vec())).await;
                        }
                        _ => stderr = None,
                    },
                }
            }
        };
        let _ = tokio::time::timeout(DRAIN, drain).await;
        self.settle(&at, &mut child, st).await;
        match status {
            Ok(status) => {
                use std::os::unix::process::ExitStatusExt;
                st.exit_code = status.code();
                st.signal = status.signal().map(process::signal_name);
                if status.success() && !st.killed {
                    Some(())
                } else {
                    st.failed |= !st.killed;
                    None
                }
            }
            Err(err) => fail(st, err.to_string()),
        }
    }

    /// Kill whatever of the phase is left and wait until it is gone: the
    /// check must not run while anything of the run can still write. With
    /// a cgroup, everything in it; without, every process below the worker
    /// (its child subreaper keeps orphans there). What does not die in
    /// time leaves the run `unsettled` (#187 review: the check used to run
    /// regardless after 5 s).
    async fn settle(&self, at: &Placement, child: &mut tokio::process::Child, st: &mut RunState) {
        let left = |at: &Placement| match &at.cgroup {
            Some(dir) => super::cgroup::members(dir).len(),
            None => descendants().len(),
        };
        let _ = child.start_kill();
        let _ = child.wait().await;
        let leftovers = left(at);
        st.leftovers = st
            .leftovers
            .saturating_add(u32::try_from(leftovers).unwrap_or(u32::MAX));
        let deadline = tokio::time::Instant::now() + SETTLE;
        loop {
            let busy = match &at.cgroup {
                Some(dir) => !emptied(dir),
                None => !descendants().is_empty(),
            };
            if !busy {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                let left: Vec<String> = descendants()
                    .iter()
                    .map(|pid| {
                        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                            .unwrap_or_default();
                        format!("{pid}: {}", stat.trim())
                    })
                    .collect();
                eprintln!(
                    "andromeda-sandbox apt-worker: processes of the run survived its end: {}",
                    left.join("; ")
                );
                st.unsettled = true;
                return;
            }
            match &at.cgroup {
                Some(_) => process::deliver(at, Signal::Kill, SignalTarget::Group),
                None => sweep_descendants(),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// The run's `policy-rc.d`: it refuses every service start, so a
/// maintainer script cannot start a root daemon. A file that was there is
/// kept, in the journal too, and put back.
struct PolicyRcD {
    original: PolicyOriginal,
    installed: std::fs::Metadata,
}

/// The policy hook's content: `exit 101` means "action forbidden".
const POLICY_SCRIPT: &[u8] =
    b"#!/bin/sh\n# Installed by the Andromeda apt channel for one run.\nexit 101\n";

impl PolicyRcD {
    /// What is there now, for the journal, before the run's goes in.
    fn original() -> std::io::Result<PolicyOriginal> {
        let path = Path::new(POLICY_RC_D);
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => Ok(PolicyOriginal::File {
                content: std::fs::read(path)?,
                mode: meta.mode() & 0o7777,
            }),
            Ok(_) => Err(std::io::Error::other("is not a regular file")),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(PolicyOriginal::Absent),
            Err(err) => Err(err),
        }
    }

    fn install(original: PolicyOriginal) -> std::io::Result<Self> {
        let path = Path::new(POLICY_RC_D);
        write_root_file(path, POLICY_SCRIPT, 0o755)?;
        Ok(Self {
            original,
            installed: std::fs::symlink_metadata(path)?,
        })
    }

    /// Compare with what was installed, then put the original back. A
    /// change, or an original that could not be put back, is a finding.
    fn finish(self) -> Option<IntegrityFinding> {
        let path = Path::new(POLICY_RC_D);
        let now = std::fs::symlink_metadata(path).ok();
        let changed = now.as_ref().is_none_or(|m| {
            (
                m.ino(),
                m.ctime(),
                m.ctime_nsec(),
                m.size(),
                m.mode(),
                m.uid(),
            ) != (
                self.installed.ino(),
                self.installed.ctime(),
                self.installed.ctime_nsec(),
                self.installed.size(),
                self.installed.mode(),
                self.installed.uid(),
            )
        });
        let restored = put_back_policy(&self.original);
        (changed || !restored).then(|| IntegrityFinding {
            path: POLICY_RC_D.to_owned(),
            change: if changed { "modified" } else { "not put back" }.into(),
            restored,
        })
    }
}

/// Put `policy-rc.d` back as it was before the run.
fn put_back_policy(original: &PolicyOriginal) -> bool {
    let path = Path::new(POLICY_RC_D);
    match original {
        PolicyOriginal::File { content, mode } => write_root_file(path, content, *mode).is_ok(),
        PolicyOriginal::Absent => match std::fs::remove_file(path) {
            Ok(()) => true,
            Err(err) => err.kind() == ErrorKind::NotFound,
        },
    }
}

fn write_root_file(path: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("andromeda-tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(content)?;
    drop(file);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path)
}

/// The channel's selfcheck: the launcher's root mode with the network plan
/// running `andromeda-sandbox selfcheck --package-manager`.
/// The channel's selfcheck in the mode decided, deciding it the first time
/// a selfcheck passes: `read_only` when `SYS_ADMIN` was kept and the same
/// selfcheck passes in the namespace (its probe refused there and
/// unchanged on the host); otherwise `detection`, and `SYS_ADMIN` goes.
async fn selfcheck(
    ctx: &mut Ctx,
    seccomp_base: Option<u32>,
    inbox: &mut mpsc::Receiver<ToWorker>,
    out: &mpsc::Sender<Frame>,
) -> Result<crate::proto::SelftestResult, String> {
    if let Some(mode) = ctx.anchor_mode {
        return run_selfcheck(ctx, seccomp_base, mode, inbox, out).await;
    }
    let plain = run_selfcheck(ctx, seccomp_base, AnchorMode::Detection, inbox, out).await;
    if !plain.as_ref().is_ok_and(|r| r.ok) {
        return plain;
    }
    if ctx.namespace {
        match run_selfcheck(ctx, seccomp_base, AnchorMode::ReadOnly, inbox, out).await {
            Ok(result) if result.ok => {
                ctx.anchor_mode = Some(AnchorMode::ReadOnly);
                return Ok(result);
            }
            Ok(result) => eprintln!(
                "andromeda-sandbox apt-worker: the anchors stay detection only; the namespace selfcheck failed: {}",
                result.failed.join(", ")
            ),
            Err(err) => eprintln!(
                "andromeda-sandbox apt-worker: the anchors stay detection only; the namespace selfcheck failed: {err}"
            ),
        }
    }
    if ctx.namespace
        && let Err(err) = caps::drop_namespace()
    {
        return Err(format!("dropping CAP_SYS_ADMIN: {err}"));
    }
    ctx.namespace = false;
    ctx.anchor_mode = Some(AnchorMode::Detection);
    plain
}

/// What the selfcheck's read-only probe holds: unchanged on the host after
/// a selfcheck in the namespace, or the namespace did not hold.
const RO_PROBE: &[u8] = b"andromeda apt namespace probe\n";

async fn run_selfcheck(
    ctx: &Ctx,
    seccomp_base: Option<u32>,
    anchors: AnchorMode,
    inbox: &mut mpsc::Receiver<ToWorker>,
    out: &mpsc::Sender<Frame>,
) -> Result<crate::proto::SelftestResult, String> {
    let request = AptRequest {
        spawn_id: SpawnId::new(),
        operation: AptOperation::Update,
        packages: Vec::new(),
        proxy: Some(format!("http://selfcheck:probe@127.0.0.1:{SELFCHECK_PORT}")),
        hidden_paths: Vec::new(),
        limits: SpawnLimits {
            wall_seconds: 15,
            cpu_seconds: Some(5),
            memory_bytes: Some(256 << 20),
            max_processes: Some(16),
        },
        label: "apt-selfcheck".into(),
    };
    let tmpdir = ctx.apt_root.join(format!("tmp-{}", request.spawn_id));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&tmpdir)
        .map_err(|e| e.to_string())?;
    // Root with DAC_OVERRIDE could write anywhere DAC says no; only
    // Landlock refuses a file here.
    let probe = PathBuf::from(format!("/var/tmp/andromeda-pm-probe-{}", SpawnId::new()));
    let made = std::fs::DirBuilder::new().mode(0o700).create(&probe);
    let ro_probe = (anchors == AnchorMode::ReadOnly).then(|| tmpdir.join("ro-probe"));
    if let Some(path) = &ro_probe {
        write_root_file(path, RO_PROBE, 0o644).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let args = SelfcheckArgs {
        kernel_dir: ctx.paths.kernel_dir(),
        spawner_sock: ctx.socket.clone(),
        lisa_home: None,
        probe_dir: made.is_ok().then(|| probe.clone()),
        seccomp: seccomp_base,
        egress: false,
        dns: false,
        package_manager: Some(SELFCHECK_PORT),
        namespace: ro_probe.clone(),
    };
    let launcher = Launcher {
        ctx,
        request: &request,
        cgroup_dir: None,
        tmpdir: &tmpdir,
        deadline: tokio::time::Instant::now() + SELFCHECK_WALL,
        anchors,
        ro_probe: ro_probe.as_deref(),
    };
    let spec = launcher.spec(AptPhase::Selfcheck, None, args.to_args());
    let mut stdout = Vec::new();
    let mut st = RunState::new(None);
    // The selfcheck exits 1 when a check fails; the report says which.
    let _ = launcher
        .launch(spec, Some(&mut stdout), &mut st, inbox, out)
        .await;
    // Read back from the host: a write the namespace let through shows.
    let held = ro_probe
        .as_ref()
        .is_none_or(|path| std::fs::read(path).is_ok_and(|b| b == RO_PROBE));
    let _ = std::fs::remove_dir_all(&probe);
    let _ = std::fs::remove_dir_all(&tmpdir);
    let requested = args.checks();
    match serde_json::from_slice::<SelfcheckReport>(&stdout) {
        Ok(report) => {
            report.validate(&requested)?;
            for check in report.checks.iter().filter(|c| !c.ok) {
                eprintln!(
                    "andromeda-sandbox apt-worker: selfcheck {}: {}",
                    check.name, check.detail
                );
            }
            let mut result = report.result(&requested);
            if made.is_err() {
                result.ok = false;
                result.failed.push(selfcheck::LANDLOCK_WRITE.to_owned());
            }
            if !held {
                result.ok = false;
                result.failed.push(selfcheck::PM_NS_READ_ONLY.to_owned());
            }
            Ok(result)
        }
        Err(err) => Err(format!(
            "the selfcheck did not report: {err}; {}",
            st.error.unwrap_or_default()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tmpdir_root_is_a_sibling_outside_the_private_directory() {
        let private = Path::new("/run/x-sandbox");
        let root = apt_root(private);
        assert_eq!(root, Path::new("/run/x-sandbox-apt"));
        assert!(!root.starts_with(private));
    }

    /// A journal in a fresh directory, and a snapshot of one restorable
    /// file (`etc/x`, "1") and one detect-only file (`lib/y`).
    fn fixture() -> (PathBuf, Standing, integrity::Snapshot) {
        let base = std::env::temp_dir().join(format!("andromeda-conclude-{}", SpawnId::new()));
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::create_dir_all(base.join("lib")).unwrap();
        std::fs::write(base.join("etc/x"), "1").unwrap();
        std::fs::write(base.join("lib/y"), "1").unwrap();
        let anchors = Anchors {
            restorable: vec![base.join("etc")],
            detect_only: vec![base.join("lib")],
            account_dir: Some(base.join("accounts")),
            ..Anchors::default()
        };
        let snapshot = integrity::snapshot(&anchors).unwrap();
        let state_dir = base.join("j");
        let standing = Standing {
            journal: Some(Journal::open(&state_dir).unwrap()),
            state_dir,
            withdrawn: None,
        };
        (base, standing, snapshot)
    }

    fn begin(standing: &Standing, run: SpawnId, snapshot: &integrity::Snapshot) {
        standing
            .journal
            .as_ref()
            .unwrap()
            .begin(&journal::Begin {
                run,
                operation: AptOperation::Remove,
                cgroup_dir: None,
                snapshot,
                policy_rc_d: &PolicyOriginal::Absent,
            })
            .unwrap();
    }

    /// The #187 re-review: a run whose processes may still be alive is
    /// neither checked nor restored (they could swap a path for a symlink
    /// under the restore). Its journal is held for the operator and the
    /// channel withdrawn as `integrity_unknown`, on disk.
    #[test]
    fn an_unsettled_run_is_neither_checked_nor_restored() {
        let (base, mut standing, snapshot) = fixture();
        let run = SpawnId::new();
        begin(&standing, run, &snapshot);
        std::fs::write(base.join("etc/x"), "2").unwrap();
        let ended = Ended {
            run,
            unsettled: true,
            journaled: true,
        };
        let report = conclude(&mut standing, &ended, &snapshot, None);
        assert!(report.findings.is_empty(), "{report:?}");
        assert_eq!(std::fs::read_to_string(base.join("etc/x")).unwrap(), "2");
        let j = standing.journal.as_ref().unwrap();
        assert!(j.pending().is_none());
        assert_eq!(j.held().unwrap().unwrap().run, run);
        let on_disk = j.withdrawn().unwrap();
        assert_eq!(on_disk.reason, ChannelWithdrawn::IntegrityUnknown);
        assert!(
            on_disk.detail.contains("held journal"),
            "{}",
            on_disk.detail
        );
        assert_eq!(standing.withdrawn, Some(on_disk));
        let _ = std::fs::remove_dir_all(base);
    }

    /// The same run once its processes are gone: restored, the journal
    /// forgotten, nothing withdrawn.
    #[test]
    fn a_settled_run_is_restored_and_forgotten() {
        let (base, mut standing, snapshot) = fixture();
        let run = SpawnId::new();
        begin(&standing, run, &snapshot);
        std::fs::write(base.join("etc/x"), "2").unwrap();
        let ended = Ended {
            run,
            unsettled: false,
            journaled: true,
        };
        let report = conclude(&mut standing, &ended, &snapshot, None);
        assert!(!report.unrestorable, "{report:?}");
        assert_eq!(std::fs::read_to_string(base.join("etc/x")).unwrap(), "1");
        let j = standing.journal.as_ref().unwrap();
        assert!(j.pending().is_none() && j.held().is_none());
        assert!(standing.withdrawn.is_none() && j.withdrawn().is_none());
        let _ = std::fs::remove_dir_all(base);
    }

    /// An unsettled run that never wrote a journal (update only) names no
    /// held journal in its withdrawal (#187 re-review NOTE).
    #[test]
    fn an_unsettled_update_names_no_held_journal() {
        let (base, mut standing, snapshot) = fixture();
        let ended = Ended {
            run: SpawnId::new(),
            unsettled: true,
            journaled: false,
        };
        let _ = conclude(&mut standing, &ended, &snapshot, None);
        let w = standing.withdrawn.unwrap();
        assert_eq!(w.reason, ChannelWithdrawn::IntegrityUnknown);
        assert!(!w.detail.contains("held journal"), "{}", w.detail);
        let _ = std::fs::remove_dir_all(base);
    }

    /// The #187 re-review, blocker 2's test: when `withdrawn.json` cannot
    /// be written, the journal stays, and the next start decides again from
    /// it instead of bringing the channel back with the change in place.
    #[test]
    fn a_withdrawal_that_cannot_be_written_keeps_the_journal() {
        let (base, mut standing, snapshot) = fixture();
        let run = SpawnId::new();
        begin(&standing, run, &snapshot);
        // Detect-only: cannot be restored, so the run withdraws the channel.
        // Another size: a same-size rewrite in the same `ctime` tick keeps
        // every compared field of a file whose content is not kept.
        std::fs::write(base.join("lib/y"), "changed").unwrap();
        // The withdrawal's temporary name is taken: its write fails.
        let blocker = base.join("j/.withdrawn.json.tmp");
        std::fs::create_dir(&blocker).unwrap();
        let ended = Ended {
            run,
            unsettled: false,
            journaled: true,
        };
        let report = conclude(&mut standing, &ended, &snapshot, None);
        assert!(report.unrestorable, "{report:?}");
        assert_eq!(
            standing.withdrawn.as_ref().map(|w| w.reason),
            Some(ChannelWithdrawn::Integrity)
        );
        let j = standing.journal.as_ref().unwrap();
        assert!(j.withdrawn().is_none(), "the withdrawal was not written");
        assert_eq!(j.pending().unwrap().unwrap().run, run, "the journal stays");
        // The next start: nothing stops the run's processes here (no
        // cgroup), so the run is held and withdrawn, this time on disk.
        std::fs::remove_dir(&blocker).unwrap();
        let mut next = Standing {
            journal: Some(Journal::open(&base.join("j")).unwrap()),
            state_dir: base.join("j"),
            withdrawn: None,
        };
        recover(&mut next);
        let j = next.journal.as_ref().unwrap();
        assert_eq!(
            j.withdrawn().map(|w| w.reason),
            Some(ChannelWithdrawn::IntegrityUnknown)
        );
        assert!(j.pending().is_none());
        assert_eq!(j.held().unwrap().unwrap().run, run);
        let _ = std::fs::remove_dir_all(base);
    }

    /// Anchors in a fresh directory: `a` (with `a/sub` and `a/file`), `b`
    /// and `deep/c` bound, `missing` not there, `real/inner` bound by way of
    /// the link `via` (`via/inner`); `other` outside them. `deep` stands for
    /// `/usr/lib`: above an anchor, and a run could rename it.
    fn link_fixture() -> (PathBuf, Vec<PathBuf>) {
        let base = std::env::temp_dir().join(format!("andromeda-links-{}", SpawnId::new()));
        for dir in ["a/sub", "b", "other", "real/inner", "deep/c"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        // The temporary directory's own path may pass through a link (macOS).
        let base = base.canonicalize().unwrap();
        std::fs::write(base.join("a/file"), "x").unwrap();
        std::fs::write(base.join("other/file"), "x").unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("via")).unwrap();
        let anchors = ["a", "b", "missing", "via/inner", "deep/c"]
            .map(|a| base.join(a))
            .to_vec();
        (base, anchors)
    }

    /// What [`anchor_alias_in`] finds with `links` (name in `a`, target)
    /// added.
    fn with_links(base: &Path, anchors: &[PathBuf], links: &[(&str, String)]) -> Option<String> {
        for (name, target) in links {
            std::os::unix::fs::symlink(target, base.join("a").join(name)).unwrap();
        }
        let found = anchor_alias_in(anchors);
        for (name, _) in links {
            std::fs::remove_file(base.join("a").join(name)).unwrap();
        }
        found
    }

    #[test]
    fn a_link_in_an_anchor_may_lead_only_into_the_bound_anchors() {
        let (base, anchors) = link_fixture();
        let at = |p: &str| base.join(p).display().to_string();
        assert_eq!(anchor_alias_in(&anchors), None);
        for (name, target) in [
            ("absolute", at("a/file")),
            ("relative", "file".into()),
            ("down-and-up", "sub/../file".into()),
            ("a-directory", "sub".into()),
            ("missing-inside", "nothing".into()),
            ("another-anchor", at("b/x")),
            ("above-and-into-another", "../b/x".into()),
        ] {
            assert_eq!(
                with_links(&base, &anchors, &[(name, target.clone())]),
                None,
                "{name} -> {target}"
            );
        }
        // A link in an anchor is followed: one to another confined link is
        // confined.
        assert_eq!(
            with_links(
                &base,
                &anchors,
                &[("hop", "sub".into()), ("through-hop", "hop/../file".into())]
            ),
            None
        );
        for (links, why) in [
            (
                vec![("out", at("other/file"))],
                format!(
                    "{} is a symbolic link that leads through {}, outside the read-only anchors",
                    at("a/out"),
                    at("other")
                ),
            ),
            (
                vec![("out", "../other/file".into())],
                format!("leads through {}, outside", at("other")),
            ),
            // Out and back in: `other` could change during the run.
            (
                vec![("out", format!("{}/../a/file", at("other")))],
                format!("leads through {}, outside", at("other")),
            ),
            // An anchor that is not there is not bound.
            (
                vec![("out", at("missing/x"))],
                format!("leads through {}, outside", at("missing")),
            ),
            (
                vec![("out", "/etc/passwd".into())],
                "leads through /etc, outside".into(),
            ),
            // Through a link in an anchor to a path outside them.
            (
                vec![("chain", "sub2/file".into()), ("sub2", at("other"))],
                format!(
                    "{} is a symbolic link that leads through {}",
                    at("a/chain"),
                    at("other")
                ),
            ),
            // Through a directory above an anchor that a run could rename,
            // from an anchor not below it (#291 review): `/etc/apt/x` to
            // `/usr/lib/andromeda/x`.
            (
                vec![("out", at("deep/c/x"))],
                format!("leads through {}, outside", at("deep")),
            ),
            (
                vec![("out", at("via/inner/x"))],
                format!("leads through {}, outside", at("via")),
            ),
            (
                vec![("l1", "l2".into()), ("l2", "l1".into())],
                format!(
                    "{} is a symbolic link that does not resolve (too many links)",
                    at("a/l1")
                ),
            ),
        ] {
            let found = with_links(&base, &anchors, &links);
            assert!(
                found.as_deref().is_some_and(|f| f.contains(&why)),
                "{links:?}: {found:?}, not {why}"
            );
        }
        // An anchor that is itself a link, and a hard link, are refused as
        // before.
        std::os::unix::fs::symlink(base.join("b"), base.join("c")).unwrap();
        let found = anchor_alias_in(&[base.join("c")]);
        assert!(
            found.is_some_and(|f| f.contains("the anchor") && f.contains("is a symbolic link"))
        );
        std::fs::hard_link(base.join("a/file"), base.join("other/alias")).unwrap();
        let found = anchor_alias_in(&anchors);
        assert!(found.is_some_and(|f| f.contains("has another name (a hard link)")));
        let _ = std::fs::remove_dir_all(base);
    }

    /// #291 review: a link passes through a directory above an anchor that
    /// a run could rename only from below it; a link above an anchor is
    /// refused; 40 links at most, the first one counted.
    #[test]
    fn links_cross_renameable_directories_only_from_below_and_end_at_40() {
        let (base, anchors) = link_fixture();
        let at = |p: &str| base.join(p).display().to_string();
        // A link below such a directory may pass through it: it shares that
        // weakness already. Unless the directory is a link itself.
        std::os::unix::fs::symlink(base.join("deep/c/x"), base.join("deep/c/y")).unwrap();
        assert_eq!(anchor_alias_in(&anchors), None);
        std::fs::remove_file(base.join("deep/c/y")).unwrap();
        std::os::unix::fs::symlink(base.join("via/inner/x"), base.join("via/inner/y")).unwrap();
        let found = anchor_alias_in(&anchors);
        assert!(
            found.as_deref().is_some_and(|f| f.contains(&format!(
                "leads through the symbolic link {}, outside",
                at("via")
            ))),
            "{found:?}"
        );
        std::fs::remove_file(base.join("via/inner/y")).unwrap();
        // 40 links at most, the first one counted (#291 review NOTE): a
        // chain of 40 resolves, one of 41 does not.
        let chain = |n: usize| -> Option<String> {
            for i in 1..n {
                std::os::unix::fs::symlink(format!("h{}", i + 1), base.join(format!("a/h{i}")))
                    .unwrap();
            }
            std::os::unix::fs::symlink("file", base.join(format!("a/h{n}"))).unwrap();
            let found = anchor_alias_in(&anchors);
            for i in 1..=n {
                std::fs::remove_file(base.join(format!("a/h{i}"))).unwrap();
            }
            found
        };
        assert_eq!(chain(40), None);
        assert!(chain(41).is_some_and(|f| f.contains("too many links")));
        let _ = std::fs::remove_dir_all(base);
    }
}
