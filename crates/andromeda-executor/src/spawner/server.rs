//! The privileged helper `andromeda-sandbox spawner` (T06 §4.3–§4.4).
//!
//! Startup (steps 1–9 of §4.4.1) runs synchronously on the main thread so
//! that the capability sets are narrowed before any other thread exists.
//! The service loop then runs on a current-thread tokio runtime.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use rustix::fs::{AtFlags, CWD, Mode};
use rustix::process::{DumpableBehavior, umask};
use rustix::thread::{CapabilitySet, Gid, Uid};
use tokio::net::UnixStream;
use tokio::net::unix::OwnedReadHalf;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot, watch};

use super::accounts::{self, Accounts};
use super::caps;
use super::codec::{read_frame_in, write_frame};
use super::config::{EgressFilterMode, SpawnerConfig};
use super::process::{self, ProcControl, Sink};
use crate::profile::{PathContext, ProfileSet};
use crate::proto::{
    Account, Attached, CapabilitiesUpdate, CapsReport, CgroupReport, ClientMessage,
    EgressFilterReport, ErrorCode, ErrorMessage, Exit, Frame, HelloOk, HelperCapabilities,
    HelperInfo, HelperLimits, HelperMessage, KillAll, KillAllOk, LandlockReport, ListOk, LiveSpawn,
    NamespacesReport, PROTOCOL_VERSION, Role, SeccompReport, SelftestReport, SelftestResult,
    ShapeError, SpawnId, SpawnKind, SpawnRequest, SpawnState, Unblock,
};
use crate::proto::{Direction, PTY_INPUT_WINDOW, StreamMode};

/// This process's own executable, resolved by the kernel at each exec.
const SELF_EXE: &str = "/proc/self/exe";

/// How often the egress filter is confirmed while it is claimed.
pub const EGRESS_RECHECK: Duration = Duration::from_secs(60);

/// H12: live processes.
pub const MAX_LIVE_SPAWNS: usize = 256;
/// H12: spawns per second.
pub const SPAWN_RATE_PER_SECOND: usize = 50;
/// How long the exit status of a detached service is kept for `attach`.
pub const DETACHED_RETENTION: Duration = Duration::from_secs(600);

/// Shared helper state.
pub struct HelperState {
    pub config: SpawnerConfig,
    pub(super) accounts: Accounts,
    pub(super) profiles: ProfileSet,
    pub(super) private_dir: PathBuf,
    pub(super) launcher: PathBuf,
    /// The report before the selftest: what startup found.
    base_capabilities: HelperCapabilities,
    /// The report with the latest selftest applied.
    capabilities: Mutex<HelperCapabilities>,
    /// Pushed to every control connection as `capabilities_changed`.
    changes: broadcast::Sender<HelperCapabilities>,
    /// One selftest at a time.
    selftest: tokio::sync::Mutex<()>,
    pub(super) cgroups: Option<super::cgroup::Cgroups>,
    info: HelperInfo,
    registry: Mutex<Registry>,
    /// The root apt channel (T06 §4.4.3).
    pub(super) apt: super::apt::Channel,
}

#[derive(Default)]
struct Registry {
    entries: HashMap<SpawnId, Entry>,
    blocked: BTreeSet<Account>,
    recent: VecDeque<Instant>,
}

pub(super) struct Entry {
    label: String,
    kind: SpawnKind,
    account: Account,
    pub(super) pid: u32,
    started_at: DateTime<Utc>,
    pub(super) attached: bool,
    /// Set by `kill_all`. The supervision watches it before and after
    /// `execve`, so the flag reaches the spawn without the control channel
    /// (which standard input can fill).
    pub(super) kill: watch::Sender<bool>,
    pub(super) control: Option<mpsc::Sender<ProcControl>>,
    pub(super) exit: Option<Exit>,
    /// An apt run (§4.4.3): every `kill_all` kills it, `list` omits it.
    apt: bool,
}

impl HelperState {
    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// H2 and H4, which depend on the live table.
    fn check_table(registry: &Registry, request: &SpawnRequest) -> Result<(), ShapeError> {
        if registry.entries.contains_key(&request.spawn_id) {
            return Err(ShapeError {
                rule: "H2",
                code: ErrorCode::SpawnIdInUse,
                message: format!("spawn {} is in use", request.spawn_id),
            });
        }
        if registry.blocked.contains(&request.account) {
            return Err(ShapeError {
                rule: "H4",
                code: ErrorCode::Blocked,
                message: format!("new {} spawns are frozen", request.account),
            });
        }
        Ok(())
    }

    /// The current capability report (T06 §4.3.3).
    pub(super) fn capabilities(&self) -> HelperCapabilities {
        self.capabilities
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Rerun the selfcheck (§4.5.4) against the startup report, keep the
    /// result and push it to the control connections if it changed. A
    /// selfcheck that was not admitted (frozen account, spawn limit) keeps
    /// the last report: nothing was learned (#157 review).
    pub(super) async fn refresh_capabilities(self: &Arc<Self>) -> HelperCapabilities {
        let _one = self.selftest.lock().await;
        let previous = self.capabilities().selftest;
        let Some(mut next) = super::selftest::run(self, &self.base_capabilities, &previous).await
        else {
            return self.capabilities();
        };
        super::apt::selftest(self, &mut next).await;
        let changed = {
            let mut current = self
                .capabilities
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let changed = *current != next;
            current.clone_from(&next);
            changed
        };
        if changed {
            let _ = self.changes.send(next.clone());
        }
        next
    }

    /// Push the apt channel's current state if it changed the report (the
    /// channel was withdrawn or its worker lost).
    pub(super) fn push_capabilities(&self) {
        let next = {
            let mut current = self
                .capabilities
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let report = self.apt.report();
            if current.root_package_manager == report {
                return;
            }
            current.root_package_manager = report;
            current.clone()
        };
        let _ = self.changes.send(next);
    }

    /// Admit an `apt` request (§4.4.3) and reserve its id: H2, H4 (any
    /// frozen account refuses it), H13 (`available`), H14 with H8, H10 and
    /// the label (`validate_shape`), and H12 (`free`: no other apt run).
    /// Returns the entry's kill flag.
    pub(super) fn admit_apt(
        &self,
        request: &crate::proto::AptRequest,
        available: bool,
        free: bool,
    ) -> Result<watch::Receiver<bool>, ShapeError> {
        let shape = |rule, code, message: String| ShapeError {
            rule,
            code,
            message,
        };
        let check = |registry: &Registry| {
            if registry.entries.contains_key(&request.spawn_id) {
                return Err(shape(
                    "H2",
                    ErrorCode::SpawnIdInUse,
                    format!("spawn {} is in use", request.spawn_id),
                ));
            }
            if !registry.blocked.is_empty() {
                return Err(shape(
                    "H4",
                    ErrorCode::Blocked,
                    "new spawns are frozen".into(),
                ));
            }
            Ok(())
        };
        check(&self.registry())?;
        if !available {
            return Err(shape(
                "H13",
                ErrorCode::PackageManagerUnavailable,
                format!(
                    "the root apt channel is not available (mode {})",
                    self.apt.mode
                ),
            ));
        }
        request.validate_shape()?;
        let mut registry = self.registry();
        check(&registry)?;
        let busy = registry.entries.values().any(|e| e.apt && e.exit.is_none());
        if !free || busy {
            return Err(shape(
                "H12",
                ErrorCode::TooManySpawns,
                "another apt run is in progress".into(),
            ));
        }
        let kill = watch::Sender::new(false);
        let receiver = kill.subscribe();
        registry.entries.insert(
            request.spawn_id,
            Entry {
                label: request.label.clone(),
                kind: SpawnKind::Exec,
                account: Account::Tool,
                pid: 0,
                started_at: Utc::now(),
                attached: true,
                kill,
                control: None,
                exit: None,
                apt: true,
            },
        );
        Ok(receiver)
    }

    /// Drop an entry that ended without an `exit` to keep.
    pub(super) fn forget(&self, id: &SpawnId) {
        self.registry().entries.remove(id);
    }

    /// Run H2–H12 and reserve the spawn id. On success the entry exists
    /// with `pid = 0` until the launcher starts.
    ///
    /// The order is the order of §4.3.5, first failure wins: H2 (in a short
    /// lock), H3, H4 (same lock as H2), H5, then H6, H7, the shape of H8,
    /// H10 and H11 (`validate_shape`), then the containment part of H8 and
    /// H9 (`check_request`), and H12 last, when the entry is reserved under
    /// the lock with H2 and H4 checked again.
    pub(super) fn admit(
        &self,
        request: &SpawnRequest,
        control: mpsc::Sender<ProcControl>,
    ) -> Result<Arc<crate::profile::Profile>, ShapeError> {
        let shape = |rule, code, message: String| ShapeError {
            rule,
            code,
            message,
        };
        let early = {
            let registry = self.registry();
            Self::check_table(&registry, request)
        };
        match early {
            Err(err) if err.rule == "H2" => return Err(err),
            _ => {}
        }
        let Some(account) = self.accounts.spawnable(request.account) else {
            return Err(shape(
                "H3",
                ErrorCode::AccountForbidden,
                KERNEL_REFUSED.into(),
            ));
        };
        if account.uid == 0 || account.uid == self.accounts.kernel.uid || account.gid == 0 {
            return Err(shape(
                "H3",
                ErrorCode::AccountForbidden,
                "account resolves to a privileged identity".into(),
            ));
        }
        early?;
        let profile = self.profiles.get(&request.profile)?;
        if !profile.accounts.contains(&request.account) || !profile.kinds.contains(&request.kind) {
            profile.check_request(request)?;
        }
        request.validate_shape()?;
        profile.check_request(request)?;
        let mut registry = self.registry();
        Self::check_table(&registry, request)?;
        let now = Instant::now();
        while registry
            .recent
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(1))
        {
            registry.recent.pop_front();
        }
        let live = registry
            .entries
            .values()
            .filter(|e| e.exit.is_none())
            .count();
        if live >= MAX_LIVE_SPAWNS || registry.recent.len() >= SPAWN_RATE_PER_SECOND {
            return Err(shape(
                "H12",
                ErrorCode::TooManySpawns,
                "too many live spawns or spawns per second".into(),
            ));
        }
        registry.recent.push_back(now);
        registry.entries.insert(
            request.spawn_id,
            Entry {
                label: request.label.clone(),
                kind: request.kind,
                account: request.account,
                pid: 0,
                started_at: Utc::now(),
                attached: true,
                kill: watch::Sender::new(false),
                control: Some(control),
                exit: None,
                apt: false,
            },
        );
        Ok(profile)
    }

    pub(super) fn update(&self, id: &SpawnId, edit: impl FnOnce(&mut Entry)) {
        if let Some(entry) = self.registry().entries.get_mut(id) {
            edit(entry);
        }
    }

    /// Record the end of a process. Detached services keep their exit
    /// status for [`DETACHED_RETENTION`]; everything else is forgotten.
    pub(super) fn finish(self: &Arc<Self>, id: SpawnId, exit: &Exit, keep: bool) {
        let mut registry = self.registry();
        if keep {
            if let Some(entry) = registry.entries.get_mut(&id) {
                entry.exit = Some(exit.clone());
                entry.control = None;
                // An attach that lost the race with the exit set this; the
                // next attach must find the kept exit, not `already_attached`.
                entry.attached = false;
                let state = Arc::clone(self);
                tokio::spawn(async move {
                    tokio::time::sleep(DETACHED_RETENTION).await;
                    state.registry().entries.remove(&id);
                });
            }
        } else {
            registry.entries.remove(&id);
        }
    }

    /// `kill_all` (T06 §4.12.8): freeze new spawns if asked, kill every
    /// live spawn of `accounts` through its cgroup or process group, wait
    /// until each of them has exited or failed to start, then sweep each
    /// account with `killall` (at least once, whatever `/proc` shows) until
    /// nothing of it is left or two seconds have passed.
    ///
    /// A spawn still starting is killed too: before its launcher starts,
    /// or while the helper waits for its status, by killing the launcher,
    /// which has not been reaped yet, so its PID is still its own. The
    /// counts are `None` when `/proc` cannot show the account's processes.
    pub(super) async fn kill_all(&self, accounts: &[Account], block_new: bool) -> KillAllOk {
        let marked: Vec<SpawnId> = {
            let mut registry = self.registry();
            if block_new {
                registry.blocked.extend(accounts.iter().copied());
            }
            registry
                .entries
                .iter()
                .filter(|(_, e)| (e.apt || accounts.contains(&e.account)) && e.exit.is_none())
                .map(|(id, e)| {
                    e.kill.send_replace(true);
                    *id
                })
                .collect()
        };
        let killed_spawns = u32::try_from(marked.len()).unwrap_or(u32::MAX);
        self.settle(&marked, KILL_SETTLE).await;
        let (mut swept, mut remaining) = (Some(0_usize), Some(0_usize));
        for account in accounts {
            // The control loop refuses `kernel` before this point.
            let Some(target) = self.accounts.spawnable(*account) else {
                continue;
            };
            let first = processes_of(target.uid);
            let deadline = Instant::now() + Duration::from_secs(2);
            let left = loop {
                self.killall(target.uid, target.gid).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                match processes_of(target.uid) {
                    Ok(alive) if alive.is_empty() => break Ok(0),
                    Ok(alive) if Instant::now() >= deadline => break Ok(alive.len()),
                    Ok(alive) => kill_by_pidfd(target.uid, &alive),
                    Err(err) => break Err(err),
                }
            };
            swept = swept.zip(first.ok()).map(|(s, f)| s + f.len());
            remaining = remaining.zip(left.ok()).map(|(r, l)| r + l);
        }
        let count = |n: Option<usize>| n.map(|n| u32::try_from(n).unwrap_or(u32::MAX));
        KillAllOk {
            accounts: accounts.to_vec(),
            killed_spawns,
            swept_pids: count(swept),
            remaining: count(remaining),
            blocked: block_new,
        }
    }

    /// Wait until every spawn in `ids` has exited or failed to start (its
    /// entry is gone or holds an exit), at most `limit`.
    async fn settle(&self, ids: &[SpawnId], limit: Duration) {
        let deadline = Instant::now() + limit;
        loop {
            let pending = {
                let registry = self.registry();
                ids.iter()
                    .any(|id| registry.entries.get(id).is_some_and(|e| e.exit.is_none()))
            };
            if !pending || Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// One `andromeda-sandbox killall` run as `uid`.
    async fn killall(&self, uid: u32, gid: u32) {
        let _ = tokio::process::Command::new(&self.launcher)
            .arg("killall")
            .arg(uid.to_string())
            .arg(gid.to_string())
            .env_clear()
            .stdin(std::process::Stdio::null())
            .status()
            .await;
    }

    /// A receiver of the spawn's kill flag. Without an entry nothing can
    /// mark the spawn any more, and the receiver never fires.
    pub(super) fn kill_watch(&self, id: &SpawnId) -> watch::Receiver<bool> {
        self.registry().entries.get(id).map_or_else(
            || watch::Sender::new(false).subscribe(),
            |e| e.kill.subscribe(),
        )
    }

    pub(super) fn unblock(&self, accounts: &[Account]) {
        self.registry().blocked.retain(|a| !accounts.contains(a));
    }

    fn list(&self) -> Vec<LiveSpawn> {
        let registry = self.registry();
        let mut spawns: Vec<LiveSpawn> = registry
            .entries
            .iter()
            .filter(|(_, e)| e.pid != 0 && !e.apt)
            .map(|(id, e)| LiveSpawn {
                spawn_id: *id,
                label: e.label.clone(),
                kind: e.kind,
                account: e.account,
                pid: e.pid,
                state: if e.exit.is_some() {
                    SpawnState::Exited
                } else {
                    SpawnState::Running
                },
                started_at: e.started_at,
                attached: e.attached,
            })
            .collect();
        spawns.sort_by_key(|s| s.started_at);
        spawns
    }
}

/// Entry point of `andromeda-sandbox spawner --config <path>`.
pub fn main(config_path: &Path) -> ExitCode {
    let (state, listener) = match startup(config_path) {
        Ok(started) => started,
        Err(message) => {
            eprintln!("andromeda-sandbox spawner: {message}");
            return ExitCode::from(1);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("andromeda-sandbox spawner: runtime: {err}");
            return ExitCode::from(1);
        }
    };
    runtime.block_on(async move {
        let listener = match tokio::net::UnixListener::from_std(listener) {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!("andromeda-sandbox spawner: listener: {err}");
                return ExitCode::from(1);
            }
        };
        let state = Arc::new(state);
        state.apt.open().await;
        // Step 6: the selfcheck needs the spawn path and so the runtime. It
        // runs before the first connection is accepted, under the narrowed
        // capability sets every later spawn inherits.
        state.refresh_capabilities().await;
        notify_ready();
        // Without CAP_NET_ADMIN the table cannot be listed again; the
        // selfcheck's `egress` check confirms it by its effect, every minute
        // while the filter is claimed (T06 §4.9.4).
        if state.base_capabilities.egress_filter.installed {
            let watched = Arc::clone(&state);
            tokio::spawn(async move {
                let mut every = tokio::time::interval(EGRESS_RECHECK);
                every.tick().await;
                loop {
                    every.tick().await;
                    watched.refresh_capabilities().await;
                }
            });
        }
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    tokio::spawn(connection(Arc::clone(&state), stream));
                }
                Err(err) => {
                    eprintln!("andromeda-sandbox spawner: accept: {err}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    })
}

/// How long `kill_all` waits for the spawns it marked to end. A starting
/// one ends as soon as its launcher is killed; a running one after its
/// pipes drain and its cgroup is removed (two seconds each at most).
const KILL_SETTLE: Duration = Duration::from_secs(10);

/// The real UID of `pid` and whether it is a zombie; `Ok(None)` when the
/// process is gone.
fn process_uid(pid: u32) -> std::io::Result<Option<(u32, bool)>> {
    let status = match std::fs::read_to_string(format!("/proc/{pid}/status")) {
        Ok(status) => status,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(str::trim)
    };
    let zombie = field("State:").is_some_and(|s| s.starts_with('Z'));
    let real = field("Uid:")
        .and_then(|ids| ids.split_whitespace().next()?.parse::<u32>().ok())
        .ok_or_else(|| std::io::Error::other(format!("/proc/{pid}/status has no Uid")))?;
    Ok(Some((real, zombie)))
}

/// Whether `/proc` hides other users' processes from this one (`hidepid`
/// other than 0): the helper has no `CAP_SYS_PTRACE` after step 7, so a
/// listing would silently miss the tool account's processes.
fn proc_hides_processes() -> bool {
    let Ok(mounts) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return true;
    };
    mounts.lines().any(|line| {
        let fields: Vec<&str> = line.split(' ').collect();
        let Some(sep) = fields.iter().position(|f| *f == "-") else {
            return false;
        };
        fields.get(4) == Some(&"/proc")
            && fields.get(sep + 1) == Some(&"proc")
            && fields.get(sep + 3).is_some_and(|opts| {
                opts.split(',').any(|o| {
                    o.strip_prefix("hidepid=")
                        .is_some_and(|v| v != "0" && v != "off")
                })
            })
    })
}

/// Live (non-zombie) processes whose real UID is `uid`.
///
/// # Errors
/// `/proc` cannot be listed, hides processes (`hidepid`), or a process's
/// status cannot be read: the count would be a guess, so there is none.
pub fn processes_of(uid: u32) -> std::io::Result<Vec<u32>> {
    if proc_hides_processes() {
        return Err(std::io::Error::other("/proc is mounted with hidepid"));
    }
    let mut pids = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if let Some((real, zombie)) = process_uid(pid)?
            && real == uid
            && !zombie
        {
            pids.push(pid);
        }
    }
    Ok(pids)
}

/// Root's own fallback for what `killall` missed (the `killall` process
/// runs as the target and can be killed by it): open a pidfd, confirm the
/// UID of the process it pins, and signal through the pidfd. A PID reused
/// before `pidfd_open` fails the UID check; one reused after it is not
/// what the pidfd names, and the signal goes nowhere.
fn kill_by_pidfd(uid: u32, pids: &[u32]) {
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
    for pid in pids {
        let Some(raw) = Pid::from_raw(i32::try_from(*pid).unwrap_or(0)) else {
            continue;
        };
        let Ok(fd) = pidfd_open(raw, PidfdFlags::empty()) else {
            continue;
        };
        if matches!(process_uid(*pid), Ok(Some((real, _))) if real == uid) {
            let _ = pidfd_send_signal(&fd, Signal::KILL);
        }
    }
}

/// Startup step 4: clear processes a previous helper left behind, and
/// log what was found, killed and left.
fn sweep_at_startup(launcher: &Path, accounts: &Accounts) {
    for account in [&accounts.tool, &accounts.harness] {
        let found = processes_of(account.uid);
        for round in 0..3 {
            let _ = std::process::Command::new(launcher)
                .arg("killall")
                .arg(account.uid.to_string())
                .arg(account.gid.to_string())
                .env_clear()
                .stdin(std::process::Stdio::null())
                .status();
            std::thread::sleep(Duration::from_millis(20));
            match processes_of(account.uid) {
                Ok(alive) if alive.is_empty() => break,
                Ok(alive) if round < 2 => kill_by_pidfd(account.uid, &alive),
                _ => break,
            }
        }
        match (found, processes_of(account.uid)) {
            (Ok(found), Ok(left)) => {
                if !found.is_empty() || !left.is_empty() {
                    eprintln!(
                        "andromeda-sandbox spawner: startup sweep of {}: {} processes found {:?}, {} left {:?}",
                        account.name,
                        found.len(),
                        found,
                        left.len(),
                        left
                    );
                }
            }
            (found, left) => eprintln!(
                "andromeda-sandbox spawner: startup sweep of {}: /proc cannot show its processes ({}), killall ran regardless",
                account.name,
                found
                    .err()
                    .or(left.err())
                    .map_or_else(String::new, |e| e.to_string())
            ),
        }
    }
}

#[allow(clippy::too_many_lines)] // the steps of §4.4.1, one after another
fn startup(config_path: &Path) -> Result<(HelperState, std::os::unix::net::UnixListener), String> {
    // Step 1: root, and a root-owned configuration nobody else can write.
    if !rustix::process::geteuid().is_root() {
        return Err("must run as root".into());
    }
    // CAP_SYS_ADMIN, where granted, is the apt worker's: out of the
    // helper's effective set before it does anything (T06-18).
    caps::lower_namespace().map_err(|err| format!("lowering CAP_SYS_ADMIN: {err}"))?;
    let meta = std::fs::metadata(config_path)
        .map_err(|err| format!("{}: {err}", config_path.display()))?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{} must be owned by root and not group- or world-writable",
            config_path.display()
        ));
    }
    let text = std::fs::read_to_string(config_path)
        .map_err(|err| format!("{}: {err}", config_path.display()))?;
    let layout = andromeda_core::install_layout().ok_or("no install layout for this platform")?;
    let config = SpawnerConfig::parse(&text, &layout).map_err(|err| err.to_string())?;

    // Step 2: accounts straight from the files, not through NSS.
    let read = |path: &str| std::fs::read_to_string(path).map_err(|err| format!("{path}: {err}"));
    let accounts = accounts::resolve(
        &config.accounts,
        &read("/etc/passwd")?,
        &read("/etc/group")?,
    )
    .map_err(|err| err.to_string())?;

    // Step 3: no privilege gain through exec, no core dumps, private files.
    rustix::thread::set_no_new_privs(true).map_err(|err| format!("no_new_privs: {err}"))?;
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|err| format!("PR_SET_DUMPABLE: {err}"))?;
    umask(Mode::from_raw_mode(0o077));
    // Each live spawn holds a few descriptors; the default soft limit of
    // 1024 would not reach the H12 limit of 256 live spawns.
    let nofile = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    let _ = rustix::process::setrlimit(
        rustix::process::Resource::Nofile,
        rustix::process::Rlimit {
            current: Some(nofile.maximum.unwrap_or(65_536).min(65_536)),
            maximum: nofile.maximum,
        },
    );

    // Step 4: clear what a previous instance left.
    // Every launcher is this very binary through `/proc/self/exe`, not its
    // path: the root apt channel can change files under /usr/bin, and a
    // replaced `andromeda-sandbox` must never be what the helper runs as
    // root. The path is resolved in each child, which is a copy of this
    // process (T06 §4.4.3).
    let launcher = PathBuf::from(SELF_EXE);
    sweep_at_startup(&launcher, &accounts);

    // Step 5: the private directory.
    let private_dir = config
        .paths
        .spawner_private_dir()
        .ok_or("this layout has no spawner directory")?
        .to_owned();
    prepare_private_dir(&private_dir)?;
    remove_leftovers(&private_dir);
    let profiles = ProfileSet::load_dir(
        &config.paths.sandbox_profiles(),
        &PathContext {
            paths: config.paths.clone(),
            tool_uid: accounts.tool.uid,
        },
        0,
    )
    .map_err(|err| format!("{}: {err}", config.paths.sandbox_profiles().display()))?;
    for (name, err) in profiles.failures() {
        eprintln!("andromeda-sandbox spawner: profile {name} unavailable: {err}");
    }
    // Step 5 (cgroups), while every capability is still held.
    let cgroups = match super::cgroup::Cgroups::prepare(&config.cgroup_base) {
        Ok(cgroups) => Some(cgroups),
        Err(reason) => {
            eprintln!("andromeda-sandbox spawner: cgroups are not delegated: {reason}");
            None
        }
    };

    // Step 5 (egress filter), while CAP_NET_ADMIN is still held.
    let initial = caps::current().map_err(|err| format!("capget: {err}"))?;
    let egress = install_egress_filter(&config, &accounts, initial.effective);

    // Before step 7: the apt worker takes its capabilities with it
    // (§4.4.3); the helper narrows exactly as without it.
    let mode = config.root_package_manager.mode();
    let apt_worker = super::apt::start(&launcher, config_path, mode, config.force_personal);

    // Step 7: narrow the capability sets.
    caps::narrow_for_listen().map_err(|err| format!("narrowing capabilities: {err}"))?;

    // Step 8: the socket, then drop CAP_CHOWN and CAP_DAC_OVERRIDE.
    let listener = listen(&config.socket, &private_dir, &accounts)?;
    let resident = caps::drop_startup_only()
        .map_err(|err| format!("dropping CAP_CHOWN and CAP_DAC_OVERRIDE: {err}"))?;

    // The capability report before the selfcheck (step 6, which runs once
    // the runtime is up).
    let mut capabilities = report(&accounts, initial.permitted, resident);
    capabilities.root_package_manager = crate::proto::PackageManagerReport {
        mode,
        available: false,
        anchors: crate::proto::AnchorMode::Detection,
        withdrawn: None,
    };
    match &cgroups {
        Some(cgroups) => capabilities.cgroup = cgroups.report(),
        // Honest about where spawns are when there is no subtree: the
        // helper's own cgroup, not nothing (#305). A reader must not take
        // it for a spawn root: `delegated` is false.
        None => capabilities.cgroup.base = super::cgroup::own_base(),
    }
    if let Some(verified_at) = egress {
        capabilities.egress_filter = EgressFilterReport {
            installed: true,
            mechanism: Some("nftables".to_owned()),
            verified_at: Some(verified_at),
        };
    }
    let info = HelperInfo {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pid: std::process::id(),
        boot_id: SpawnId::new().to_string(),
    };
    Ok((
        HelperState {
            config,
            accounts,
            profiles,
            private_dir,
            launcher,
            capabilities: Mutex::new(capabilities.clone()),
            base_capabilities: capabilities,
            changes: broadcast::channel(8).0,
            selftest: tokio::sync::Mutex::new(()),
            cgroups,
            info,
            registry: Mutex::new(Registry::default()),
            apt: super::apt::Channel::new(mode, apt_worker),
        },
        listener,
    ))
}

/// Step 5: load and verify the egress filter when configured and
/// `CAP_NET_ADMIN` is held (T06 §4.9.4). Returns when it was verified.
fn install_egress_filter(
    config: &SpawnerConfig,
    accounts: &Accounts,
    effective: CapabilitySet,
) -> Option<DateTime<Utc>> {
    match config.egress_filter {
        EgressFilterMode::Off => None,
        EgressFilterMode::Auto if !effective.contains(CapabilitySet::NET_ADMIN) => None,
        EgressFilterMode::Auto => match super::pf::install(accounts.harness.uid, accounts.tool.uid)
        {
            Ok(verified_at) => Some(verified_at),
            Err(reason) => {
                eprintln!("andromeda-sandbox spawner: egress filter not installed: {reason}");
                None
            }
        },
    }
}

fn prepare_private_dir(dir: &Path) -> Result<(), String> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(format!("{}: {err}", dir.display())),
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    if !meta.is_dir() || meta.uid() != 0 || meta.permissions().mode() & 0o777 != 0o700 {
        return Err(format!(
            "{} must be a root-owned directory with mode 0700",
            dir.display()
        ));
    }
    Ok(())
}

use std::os::unix::fs::DirBuilderExt;

/// Spec files, status FIFOs and half-made sockets a previous instance left
/// in the private directory. Specs carry environments.
fn remove_leftovers(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if [".spec.json", ".apt.json", ".json.tmp", ".status", ".sock"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Step 8. The socket is bound, chowned and checked inside the private
/// directory, which only root can enter, and only then renamed into place:
/// the kernel account owns the socket's directory and could otherwise swap
/// the name between `bind` and `lchown`. `rename` replaces whatever is at
/// the target (a symlink included) without following it, so both paths
/// must be on one file system.
fn listen(
    socket: &Path,
    private_dir: &Path,
    accounts: &Accounts,
) -> Result<std::os::unix::net::UnixListener, String> {
    let show = socket.display();
    let staging = private_dir.join(format!("spawner-{}.sock", SpawnId::new()));
    let staged = staging.display();
    let previous = umask(Mode::from_raw_mode(0o177));
    let bound = std::os::unix::net::UnixListener::bind(&staging);
    umask(previous);
    let listener = bound.map_err(|err| format!("{staged}: bind: {err}"))?;
    let placed = (|| {
        rustix::fs::chownat(
            CWD,
            &staging,
            Some(Uid::from_raw(accounts.kernel.uid)),
            Some(Gid::from_raw(accounts.kernel.gid)),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|err| format!("{staged}: lchown: {err}"))?;
        let meta = std::fs::symlink_metadata(&staging).map_err(|err| format!("{staged}: {err}"))?;
        if !meta.file_type().is_socket()
            || meta.uid() != accounts.kernel.uid
            || meta.permissions().mode() & 0o777 != 0o600
        {
            return Err(format!(
                "{staged} is not a 0600 socket owned by the kernel account"
            ));
        }
        rustix::fs::rename(&staging, socket).map_err(|err| {
            format!("{show}: rename from {staged}: {err} (both must be on one file system)")
        })?;
        let placed = std::fs::symlink_metadata(socket).map_err(|err| format!("{show}: {err}"))?;
        if (placed.dev(), placed.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!("{show} changed while it was being placed"));
        }
        Ok(())
    })();
    if let Err(err) = placed {
        let _ = std::fs::remove_file(&staging);
        return Err(err);
    }
    listener
        .set_nonblocking(true)
        .map_err(|err| format!("{show}: {err}"))?;
    Ok(listener)
}

fn report(
    accounts: &Accounts,
    initial: CapabilitySet,
    resident: CapabilitySet,
) -> HelperCapabilities {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let filters = status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp_filters:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let not_run = SelftestResult {
        ok: false,
        failed: vec![crate::launcher::selfcheck::NOT_RUN.to_owned()],
    };
    let abi = crate::launcher::landlock::probe_abi();
    HelperCapabilities {
        backend: if abi.is_some() {
            "linux-landlock"
        } else {
            "linux-uid"
        }
        .to_owned(),
        kernel_release: std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_owned()),
        accounts: accounts.report(),
        uid_separation: true,
        caps: CapsReport {
            effective: caps::names(resident),
            dropped_after_startup: caps::names(
                initial
                    & (CapabilitySet::CHOWN
                        | CapabilitySet::NET_ADMIN
                        | CapabilitySet::DAC_OVERRIDE),
            ),
        },
        no_new_privs: true,
        landlock: LandlockReport {
            abi,
            fs: abi.is_some(),
            net: abi.is_some_and(|n| n >= 4),
            scopes: abi.is_some_and(|n| n >= 6),
        },
        seccomp: SeccompReport {
            // The kernel supports filters (`Seccomp_filters:` exists only
            // with CONFIG_SECCOMP_FILTER; `Seccomp:` only needs strict
            // mode); the selfcheck (T06-9) confirms that this environment
            // lets the launcher add them.
            available: status.lines().any(|l| l.starts_with("Seccomp_filters:")),
            preexisting_filters: filters,
        },
        cgroup: CgroupReport {
            version: None,
            delegated: false,
            base: None,
            controllers: Vec::new(),
            kill: false,
            exec_pool_memory_max_bytes: None,
        },
        egress_filter: EgressFilterReport {
            installed: false,
            mechanism: None,
            verified_at: None,
        },
        namespaces: NamespacesReport {
            user: false,
            mount: false,
            network: false,
        },
        root_package_manager: crate::proto::PackageManagerReport::off(),
        selftest: SelftestReport {
            tool: not_run.clone(),
            harness: not_run,
            package_manager: None,
        },
        limits: HelperLimits {
            max_live_spawns: u32::try_from(MAX_LIVE_SPAWNS).unwrap_or(u32::MAX),
            spawn_rate_per_second: u32::try_from(SPAWN_RATE_PER_SECOND).unwrap_or(u32::MAX),
        },
    }
}

fn notify_ready() {
    let Some(target) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let Ok(socket) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    let bytes = target.as_encoded_bytes();
    let _ = if let Some(name) = bytes.strip_prefix(b"@") {
        use std::os::linux::net::SocketAddrExt;
        std::os::unix::net::SocketAddr::from_abstract_name(name)
            .and_then(|addr| socket.send_to_addr(b"READY=1", &addr))
    } else {
        socket.send_to(b"READY=1", Path::new(&target))
    };
}

// ---------------------------------------------------------------------------
// Connections
// ---------------------------------------------------------------------------

pub(super) enum Received {
    Message(ClientMessage),
    Frame(Frame),
    Closed,
}

pub(super) async fn receive(reader: &mut OwnedReadHalf) -> Result<Received, ErrorMessage> {
    receive_in(reader, StreamMode::Pipe).await
}

/// [`receive`] on a connection in `mode`: after a `spawn` with a terminal,
/// `pty` frames instead of the pipe frames (T06 §4.3.1).
pub(super) async fn receive_in(
    reader: &mut OwnedReadHalf,
    mode: StreamMode,
) -> Result<Received, ErrorMessage> {
    match read_frame_in(reader, Direction::ToHelper, mode).await {
        Ok(Some(Frame::Control(text))) => ClientMessage::decode(&text)
            .map(Received::Message)
            .map_err(|err| err.to_message()),
        Ok(Some(frame)) => Ok(Received::Frame(frame)),
        Ok(None) => Ok(Received::Closed),
        Err(err) => Err(ErrorMessage {
            code: ErrorCode::BadFrame,
            rule: Some("H1".into()),
            message: err.to_string(),
        }),
    }
}

pub(super) async fn reply(out: &mpsc::Sender<Frame>, message: HelperMessage) -> bool {
    match message.to_frame() {
        Ok(frame) => out.send(frame).await.is_ok(),
        Err(_) => false,
    }
}

/// Why the helper refuses every request naming the kernel account.
const KERNEL_REFUSED: &str = "the kernel account is started only by andromeda-init";

fn error(code: ErrorCode, rule: Option<&str>, message: impl Into<String>) -> HelperMessage {
    HelperMessage::error(code, rule, message)
}

async fn connection(state: Arc<HelperState>, stream: UnixStream) {
    // Only andromedad may talk to the helper. Anyone else is dropped
    // without a single byte.
    match stream.peer_cred() {
        Ok(cred) if cred.uid() == state.accounts.kernel.uid => {}
        _ => return,
    }
    // Subscribe before `hello_ok` carries the report, so no change is lost.
    let changes = state.changes.subscribe();
    let (mut reader, mut writer) = stream.into_split();
    // Small on purpose: every frame is up to 64 KiB, and the helper serves
    // up to 256 processes within the budget of T06 §4.16.
    let (out, mut out_rx) = mpsc::channel::<Frame>(4);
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
    let role = match receive(&mut reader).await {
        Ok(Received::Message(ClientMessage::Hello(hello)))
            if hello.protocol != PROTOCOL_VERSION =>
        {
            reply(
                &out,
                error(
                    ErrorCode::ProtocolMismatch,
                    None,
                    format!("helper speaks protocol {PROTOCOL_VERSION}"),
                ),
            )
            .await;
            None
        }
        Ok(Received::Message(ClientMessage::Hello(hello))) => {
            let capabilities =
                (hello.role == Role::Control).then(|| Box::new(state.capabilities()));
            let ok = HelperMessage::HelloOk(HelloOk {
                protocol: PROTOCOL_VERSION,
                helper: state.info.clone(),
                capabilities,
            });
            reply(&out, ok).await.then_some(hello.role)
        }
        Ok(Received::Closed) => None,
        Ok(_) => {
            reply(
                &out,
                error(
                    ErrorCode::InvalidRequest,
                    Some("H1"),
                    "the first frame must be hello",
                ),
            )
            .await;
            None
        }
        Err(err) => {
            reply(&out, HelperMessage::Error(err)).await;
            None
        }
    };
    match role {
        Some(Role::Control) => {
            let push = tokio::spawn(push_changes(changes, out.clone()));
            control_loop(&state, &mut reader, &out).await;
            push.abort();
            let _ = push.await;
        }
        Some(Role::Process) => process_loop(&state, &mut reader, &out).await,
        None => {}
    }
    drop(out);
    let _ = writer_task.await;
}

/// Forward capability changes to one control connection.
async fn push_changes(
    mut changes: broadcast::Receiver<HelperCapabilities>,
    out: mpsc::Sender<Frame>,
) {
    loop {
        match changes.recv().await {
            Ok(capabilities) => {
                let update = CapabilitiesUpdate {
                    capabilities: Box::new(capabilities),
                };
                if !reply(&out, HelperMessage::CapabilitiesChanged(update)).await {
                    return;
                }
            }
            Err(RecvError::Lagged(_)) => {}
            Err(RecvError::Closed) => return,
        }
    }
}

async fn control_loop(
    state: &Arc<HelperState>,
    reader: &mut OwnedReadHalf,
    out: &mpsc::Sender<Frame>,
) {
    loop {
        let answer = match receive(reader).await {
            Ok(Received::Message(message)) => match message {
                ClientMessage::Ping {} => HelperMessage::Pong {},
                ClientMessage::List {} => HelperMessage::ListOk(ListOk {
                    spawns: state.list(),
                }),
                ClientMessage::Capabilities(query) => {
                    let capabilities = if query.refresh {
                        state.refresh_capabilities().await
                    } else {
                        state.capabilities()
                    };
                    HelperMessage::CapabilitiesOk(CapabilitiesUpdate {
                        capabilities: Box::new(capabilities),
                    })
                }
                ClientMessage::KillAll(KillAll { accounts, .. })
                | ClientMessage::Unblock(Unblock { accounts })
                    if accounts.contains(&Account::Kernel) =>
                {
                    error(ErrorCode::AccountForbidden, Some("H3"), KERNEL_REFUSED)
                }
                ClientMessage::KillAll(request) => HelperMessage::KillAllOk(
                    state.kill_all(&request.accounts, request.block_new).await,
                ),
                ClientMessage::Unblock(request) => {
                    state.unblock(&request.accounts);
                    HelperMessage::Ok {}
                }
                other => {
                    reply(
                        out,
                        error(
                            ErrorCode::InvalidRequest,
                            Some("H1"),
                            format!("{} is not a control message", other.type_name()),
                        ),
                    )
                    .await;
                    return;
                }
            },
            Ok(Received::Frame(_)) => {
                reply(
                    out,
                    error(
                        ErrorCode::BadFrame,
                        Some("H1"),
                        "data frames are not allowed on the control connection",
                    ),
                )
                .await;
                return;
            }
            Ok(Received::Closed) => return,
            Err(err) => {
                reply(out, HelperMessage::Error(err)).await;
                return;
            }
        };
        if !reply(out, answer).await {
            return;
        }
    }
}

async fn process_loop(
    state: &Arc<HelperState>,
    reader: &mut OwnedReadHalf,
    out: &mpsc::Sender<Frame>,
) {
    // Second frame: spawn, or attach (which may be retried after
    // `not_found` or `already_attached`).
    let (control, done, mode) = loop {
        match receive(reader).await {
            Ok(Received::Message(ClientMessage::Spawn(request))) => {
                let (control, control_rx) = mpsc::channel(8);
                let profile = match state.admit(&request, control.clone()) {
                    Ok(profile) => profile,
                    Err(err) => {
                        reply(out, error(err.code, Some(err.rule), err.message)).await;
                        return;
                    }
                };
                // A terminal decides the data frames from here on.
                let mode = request.stdio.stream_mode();
                let (done_tx, done) = oneshot::channel();
                let sink = Sink::new(out.clone(), done_tx);
                let basis = process::Basis::of(&state.capabilities());
                tokio::spawn(process::supervise(
                    Arc::clone(state),
                    *request,
                    profile,
                    sink,
                    control_rx,
                    basis,
                ));
                break (control, done, mode);
            }
            Ok(Received::Message(ClientMessage::Apt(request))) => {
                super::apt::serve(state, *request, reader, out).await;
                return;
            }
            // Only detached services can be attached, and a terminal is
            // never detached (H11): an attached connection is a pipe one.
            Ok(Received::Message(ClientMessage::Attach(attach))) => {
                match attach_to(state, attach.spawn_id, out).await {
                    AttachOutcome::Attached(control, done) => {
                        break (control, done, StreamMode::Pipe);
                    }
                    AttachOutcome::Finished => return,
                    AttachOutcome::Retry => {}
                }
            }
            Ok(Received::Closed) => return,
            Ok(_) => {
                reply(
                    out,
                    error(
                        ErrorCode::InvalidRequest,
                        Some("H1"),
                        "expected spawn or attach",
                    ),
                )
                .await;
                return;
            }
            Err(err) => {
                reply(out, HelperMessage::Error(err)).await;
                return;
            }
        }
    };
    relay(reader, out, &control, done, mode).await;
}

/// After `spawn` or `attach`: hand what the client sends to the process
/// task until either side is done.
async fn relay(
    reader: &mut OwnedReadHalf,
    out: &mpsc::Sender<Frame>,
    control: &mpsc::Sender<ProcControl>,
    mut done: oneshot::Receiver<()>,
    mode: StreamMode,
) {
    // The client's window of unanswered keyboard input (T06 §4.3.6): a
    // slot per `pty` frame, back once the frame is written in full.
    let window = Arc::new(Semaphore::new(PTY_INPUT_WINDOW));
    loop {
        let received = tokio::select! {
            received = receive_in(reader, mode) => received,
            _ = &mut done => return,
        };
        // The decoder already refused data frames of the other mode
        // (`bad_frame`); `resize` needs a terminal too.
        let message = match received {
            Ok(Received::Message(ClientMessage::Signal(signal))) => {
                ProcControl::Signal(signal.signal, signal.target)
            }
            Ok(Received::Message(ClientMessage::Resize(size))) if mode == StreamMode::Pty => {
                ProcControl::Resize(size)
            }
            Ok(Received::Message(ClientMessage::Hangup {})) if mode == StreamMode::Pty => {
                ProcControl::Hangup
            }
            Ok(Received::Frame(Frame::Stdin(bytes))) => ProcControl::Stdin(bytes),
            Ok(Received::Frame(Frame::StdinClose)) => ProcControl::CloseStdin,
            Ok(Received::Frame(Frame::Pty(bytes))) => {
                let Ok(slot) = Arc::clone(&window).try_acquire_owned() else {
                    // Past the window the frame could only be dropped or
                    // block the signals behind it. The terminal is hung up
                    // first, as for a client that left: telling a client
                    // that stopped reading must not keep it open.
                    let _ = control.send(ProcControl::Disconnected).await;
                    let message = format!(
                        "more than {PTY_INPUT_WINDOW} pty frames are not answered by pty_written"
                    );
                    reply(out, error(ErrorCode::InvalidRequest, Some("H1"), message)).await;
                    return;
                };
                ProcControl::Pty((bytes, slot))
            }
            Ok(Received::Closed) => {
                let _ = control.send(ProcControl::Disconnected).await;
                return;
            }
            Ok(_) => {
                let message = match mode {
                    StreamMode::Pipe => "only signal and stdin may follow spawn",
                    StreamMode::Pty => "only signal, resize, hangup and pty input may follow spawn",
                };
                reply(out, error(ErrorCode::InvalidRequest, Some("H1"), message)).await;
                let _ = control.send(ProcControl::Disconnected).await;
                return;
            }
            Err(err) => {
                reply(out, HelperMessage::Error(err)).await;
                let _ = control.send(ProcControl::Disconnected).await;
                return;
            }
        };
        if control.send(message).await.is_err() {
            return;
        }
    }
}

enum AttachOutcome {
    Attached(mpsc::Sender<ProcControl>, oneshot::Receiver<()>),
    Finished,
    Retry,
}

async fn attach_to(
    state: &Arc<HelperState>,
    id: SpawnId,
    out: &mpsc::Sender<Frame>,
) -> AttachOutcome {
    enum Found {
        Missing,
        Busy,
        Exited(u32, Exit),
        Running(mpsc::Sender<ProcControl>),
    }
    let found = {
        let mut registry = state.registry();
        match registry.entries.get_mut(&id) {
            None => Found::Missing,
            Some(entry) if entry.attached => Found::Busy,
            Some(entry) => match (&entry.exit, &entry.control) {
                (Some(exit), _) => Found::Exited(entry.pid, exit.clone()),
                (None, Some(control)) => {
                    entry.attached = true;
                    Found::Running(control.clone())
                }
                (None, None) => Found::Missing,
            },
        }
    };
    match found {
        Found::Missing => {
            reply(
                out,
                error(ErrorCode::NotFound, None, format!("no detached spawn {id}")),
            )
            .await;
            AttachOutcome::Retry
        }
        Found::Busy => {
            reply(
                out,
                error(
                    ErrorCode::AlreadyAttached,
                    None,
                    format!("spawn {id} is attached"),
                ),
            )
            .await;
            AttachOutcome::Retry
        }
        Found::Exited(pid, exit) => {
            state.registry().entries.remove(&id);
            reply(
                out,
                HelperMessage::Attached(Attached {
                    spawn_id: id,
                    pid,
                    state: SpawnState::Exited,
                }),
            )
            .await;
            reply(out, HelperMessage::Exit(exit)).await;
            AttachOutcome::Finished
        }
        Found::Running(control) => {
            let (done_tx, done) = oneshot::channel();
            if control
                .send(ProcControl::Attach(Sink::new(out.clone(), done_tx)))
                .await
                .is_err()
            {
                // The process ended meanwhile; its exit will be kept.
                state.update(&id, |entry| entry.attached = false);
                reply(
                    out,
                    error(ErrorCode::NotFound, None, format!("spawn {id} has ended")),
                )
                .await;
                return AttachOutcome::Retry;
            }
            AttachOutcome::Attached(control, done)
        }
    }
}
