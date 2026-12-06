//! The kernel's origin check (F04 §6.2.2): an `operator` deciding over the
//! control socket must not be a process the agent's desktop reaches. The
//! CLI checks this too, but a client can be bypassed; this runs on the
//! peer PID taken when the connection was accepted (T04 §4.4), and on that
//! process only: its start time, also taken at accept, must still match,
//! so a reused PID is refused rather than judged.
//!
//! In order; the first that hits refuses, and so does anything that cannot
//! be read (#287 review: what cannot be shown is never allowed):
//! 1. no PID, `/proc/<pid>` unreadable (`hidepid`), or another process now
//!    holds the PID;
//! 2. the process is in a cgroup the privileged helper made for a spawn:
//!    strictly below the base the helper reports in its handshake
//!    (`HelloOk.capabilities.cgroup.base`, T06 §4.10.1) and not its own
//!    `supervisor` cgroup, compared component by component. An operator's
//!    process is never spawned by the helper, and cgroups survive `setsid`
//!    and reparenting. Without delegated cgroups (the default container,
//!    where spawns stay in the helper's, and the container's, own cgroup)
//!    there is no such evidence and this check is skipped (#305); a base
//!    that is the cgroup root (`/`) is no evidence either: every process
//!    but those in the root itself is below it;
//! 3. its login UID (`/proc/<pid>/loginuid`, set by PAM at login and kept
//!    across `su`, `setsid` and reparenting) is `lisa`'s or `agent`'s: a
//!    desktop the agent logged into. A kernel without it skips this one;
//! 4. walking `PPid` up to PID 1, the process itself or an ancestor runs
//!    with `no_new_privs` (`NoNewPrivs: 1` in its status; a status without
//!    the field refuses), or has `lisa`'s or `agent`'s UID, real or
//!    effective. Every spawn of the privileged helper runs with
//!    `no_new_privs` (T06 §4.5.2); the flag is inherited and can never be
//!    cleared, so it survives `setsid -f` and reparenting to init. An
//!    operator's shell does not have it, unless the operator's own
//!    environment sets it (`--security-opt no-new-privileges`, a systemd
//!    unit's `NoNewPrivileges=`): then every decision from it is refused
//!    (fail closed, coordinator 2026-12-06). An ancestry deeper than
//!    [`MAX_ANCESTORS`] refuses; PID 1 and processes outside this PID
//!    namespace end the walk unread;
//! 5. the controlling terminal is `/dev/pts/N` owned by `lisa` or `agent`.
//!
//! Which of these hold in each v0.2.0 deployment: F04 §6.2.2. The
//! `no_new_privs` part of check 4 is the one that holds in every one.
//!
//! Elsewhere than Linux the check cannot be made, and so refuses.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// How far up the parent chain the check walks; deeper refuses.
pub const MAX_ANCESTORS: usize = 64;

/// The login UID of a process no login set.
const NO_LOGIN: u32 = u32::MAX;

/// Where the check reads from: `/proc` and `/dev/pts` (tests point
/// elsewhere).
#[derive(Debug, Clone)]
pub struct Roots {
    pub proc: PathBuf,
    pub pts: PathBuf,
}

impl Roots {
    #[must_use]
    pub fn system() -> Self {
        Self {
            proc: PathBuf::from("/proc"),
            pts: PathBuf::from("/dev/pts"),
        }
    }
}

/// The start time of `pid` (`/proc/<pid>/stat` field 22, clock ticks since
/// boot), taken when its connection is accepted; `None` elsewhere than
/// Linux or when it cannot be read.
#[must_use]
pub fn start_time(pid: Option<i32>) -> Option<u64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let pid = pid.filter(|p| *p > 0)?;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat_field(&stat, 22)
}

/// What the check compares a process with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OriginFacts {
    /// The UIDs of `lisa` and `agent`.
    pub agents: Vec<u32>,
    /// The base of the helper's spawn cgroups, as its handshake reports it
    /// when cgroups are delegated (`/sys/fs/cgroup/<…>` or relative to
    /// it); `None` when they are not, or before `andromedad` holds the
    /// handshake (startup step 7): check 2 then has no evidence.
    pub cgroup_base: Option<String>,
}

/// Why a decision from `pid` (started at `start`) is refused, as
/// `details.evidence`; `None` when none of the checks hit.
#[must_use]
pub fn agent_surface(pid: Option<i32>, start: Option<u64>, facts: &OriginFacts) -> Option<String> {
    if pid.is_none_or(|p| p <= 0) {
        return Some("the peer's PID is unknown".into());
    }
    if cfg!(target_os = "linux") {
        agent_surface_in(&Roots::system(), pid, start, facts)
    } else {
        Some("the origin check is not available on this platform".into())
    }
}

/// [`agent_surface`] over `roots`.
#[must_use]
pub fn agent_surface_in(
    roots: &Roots,
    pid: Option<i32>,
    start: Option<u64>,
    facts: &OriginFacts,
) -> Option<String> {
    let agents = facts.agents.as_slice();
    let Some(pid) = pid.filter(|p| *p > 0) else {
        return Some("the peer's PID is unknown".into());
    };
    let dir = roots.proc.join(pid.to_string());
    // 1.
    let Ok(stat_line) = std::fs::read_to_string(dir.join("stat")) else {
        return Some(format!("/proc/{pid} cannot be read"));
    };
    match (start, stat_field(&stat_line, 22)) {
        (Some(at_accept), Some(now)) if at_accept == now => {}
        _ => return Some(format!("process {pid} is not the one that connected")),
    }
    let Ok(status) = std::fs::read_to_string(dir.join("status")) else {
        return Some(format!("/proc/{pid}/status cannot be read"));
    };
    // 2.
    let Ok(cgroups) = std::fs::read_to_string(dir.join("cgroup")) else {
        return Some(format!("/proc/{pid}/cgroup cannot be read"));
    };
    if let Some(base) = &facts.cgroup_base
        && let Some(path) = cgroups
            .lines()
            .filter_map(|l| l.splitn(3, ':').nth(2))
            .find(|p| spawned_below(p, base))
    {
        return Some(format!(
            "cgroup {path} is one the privileged helper made for a spawn"
        ));
    }
    // 3.
    match std::fs::read_to_string(dir.join("loginuid")) {
        Ok(text) => match text.trim().parse::<u32>() {
            Ok(uid) if uid != NO_LOGIN && agents.contains(&uid) => {
                return Some(format!("process {pid} belongs to a login of uid {uid}"));
            }
            Ok(_) => {}
            Err(_) => return Some(format!("/proc/{pid}/loginuid does not parse")),
        },
        // No audit support in this kernel: nothing to read.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Some(format!("/proc/{pid}/loginuid cannot be read")),
    }
    // 4.
    if let Some(refusal) = ancestors(&roots.proc, pid, status, agents) {
        return Some(refusal);
    }
    // 5.
    let Some(tty) = stat_field(&stat_line, 7) else {
        return Some(format!("/proc/{pid}/stat does not parse"));
    };
    if let Some(n) = u32::try_from(tty).ok().and_then(pts_number) {
        let path = roots.pts.join(n.to_string());
        match std::fs::metadata(&path) {
            Ok(meta) if agents.contains(&meta.uid()) => {
                return Some(format!(
                    "controlling tty /dev/pts/{n} owned by uid {}",
                    meta.uid()
                ));
            }
            Ok(_) => {}
            Err(_) => return Some(format!("controlling tty /dev/pts/{n} cannot be read")),
        }
    }
    None
}

/// Check 4, from `pid` (whose status is `status`) up to PID 1.
fn ancestors(proc: &Path, pid: i32, status: String, agents: &[u32]) -> Option<String> {
    let mut current = (pid, status);
    for _ in 0..=MAX_ANCESTORS {
        let (at, text) = &current;
        if let Some(refusal) = no_new_privs(*at, text) {
            return Some(refusal);
        }
        if let Some(uid) = field(text, "Uid:")
            .into_iter()
            .take(2)
            .find(|uid| agents.contains(uid))
        {
            return Some(format!("process {at} runs as uid {uid}"));
        }
        let parent = match field(text, "PPid:").first() {
            // PID 1, or outside this PID namespace (0): the walk ends.
            Some(&p) if p <= 1 => return None,
            Some(&p) => p,
            None => return Some(format!("/proc/{at}/status has no PPid")),
        };
        let Ok(parent) = i32::try_from(parent) else {
            return Some(format!("process {at} has parent {parent}"));
        };
        let Ok(text) = std::fs::read_to_string(proc.join(parent.to_string()).join("status")) else {
            return Some(format!("/proc/{parent} cannot be read"));
        };
        current = (parent, text);
    }
    Some(format!(
        "process {pid} has more than {MAX_ANCESTORS} ancestors"
    ))
}

/// Check 4's `no_new_privs` part for one process whose status is `status`: why it is refused
/// for `no_new_privs`, or `None` when the flag is clear. The evidence names
/// both sources of the flag, so an operator refused from an environment
/// that sets it is not sent to "a container exec" that has it too (#287
/// re-review).
fn no_new_privs(pid: i32, status: &str) -> Option<String> {
    match field(status, "NoNewPrivs:").first() {
        Some(0) => None,
        Some(_) => Some(format!(
            "process {pid} runs with no_new_privs, as every spawn of the privileged helper \
             does, and as every process does where the operator's own environment sets \
             no-new-privileges (docker run --security-opt no-new-privileges, Kubernetes \
             allowPrivilegeEscalation: false, systemd NoNewPrivileges=): no decision is \
             taken from either"
        )),
        None => Some(format!("/proc/{pid}/status has no NoNewPrivs")),
    }
}

/// Whether the cgroup `path` (as `/proc/<pid>/cgroup` shows it) is
/// strictly below the helper's `base` and not its `supervisor` cgroup,
/// component by component (`/andromeda-x` is not below `/andromeda`). A
/// base that is the cgroup root is below nothing: not applicable.
#[must_use]
pub fn spawned_below(path: &str, base: &str) -> bool {
    let parts = |p: &str| -> Vec<String> {
        p.split('/')
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let mut base = parts(base);
    // The handshake may name it under the cgroup mount.
    if base.starts_with(&["sys".to_owned(), "fs".to_owned(), "cgroup".to_owned()]) {
        base.drain(..3);
    }
    if base.is_empty() {
        return false;
    }
    let path = parts(path);
    path.len() > base.len() && path.starts_with(&base) && path[base.len()] != "supervisor"
}

/// Field `n` (1-based, as `proc(5)` numbers them) of a `/proc/<pid>/stat`
/// line; the command name in parentheses may hold spaces.
fn stat_field(stat: &str, n: usize) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(n.checked_sub(3)?)?.parse().ok()
}

/// The numbers after `name` in a `/proc/<pid>/status` line.
fn field(status: &str, name: &str) -> Vec<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(name))
        .map(|rest| {
            rest.split_whitespace()
                .filter_map(|v| v.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// `/dev/pts/N` for a `tty_nr` (Unix 98 ptys: majors 136–143).
#[must_use]
pub fn pts_number(tty_nr: u32) -> Option<u32> {
    let major = (tty_nr >> 8) & 0xfff;
    let minor = (tty_nr & 0xff) | ((tty_nr >> 12) & 0x000f_ff00);
    (136..=143)
        .contains(&major)
        .then(|| (major - 136) * 256 + minor)
}
