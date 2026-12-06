//! The kernel's origin check (F04 §6.2.2): an `operator` deciding over the
//! control socket must not be a process the agent's desktop reaches. The
//! CLI checks this too, but a client can be bypassed; this runs on the
//! peer PID taken when the connection was accepted (T04 §4.4).
//!
//! Linux, in order; the first that hits refuses:
//! 1. no PID, or `/proc/<pid>` unreadable (`hidepid`): the origin cannot be
//!    shown, so no decision;
//! 2. the process is in the privileged helper's cgroup subtree
//!    (`/andromeda/…`, T06 §4.10.1): an operator's process is never spawned
//!    by the helper, and cgroups survive reparenting;
//! 3. walking `PPid` up to PID 1 (at most 64 steps), an ancestor whose real
//!    or effective UID is `lisa` or `agent`;
//! 4. the controlling terminal is `/dev/pts/N` owned by `lisa` or `agent`:
//!    after `su` the terminal stays, which catches a reparented process 3
//!    misses.
//!
//! Elsewhere the check cannot be made, and so refuses (F04 §8 item 4).

/// How far up the parent chain the check walks.
pub const MAX_ANCESTORS: usize = 64;

/// Why a decision from `pid` is refused, as `details.evidence`; `None` when
/// none of the checks hit. `agents`: the UIDs of `lisa` and `agent`.
#[must_use]
pub fn agent_surface(pid: Option<i32>, agents: &[u32]) -> Option<String> {
    let Some(pid) = pid.filter(|p| *p > 0) else {
        return Some("the peer's PID is unknown".into());
    };
    check(pid, agents)
}

#[cfg(target_os = "linux")]
fn check(pid: i32, agents: &[u32]) -> Option<String> {
    use std::os::unix::fs::MetadataExt as _;
    let status = |pid: i32| std::fs::read_to_string(format!("/proc/{pid}/status")).ok();
    // 1.
    let Some(first) = status(pid) else {
        return Some(format!("/proc/{pid} cannot be read"));
    };
    // 2.
    match std::fs::read_to_string(format!("/proc/{pid}/cgroup")) {
        Ok(cgroups) => {
            if let Some(path) = cgroups
                .lines()
                .filter_map(|l| l.splitn(3, ':').nth(2))
                .find(|p| *p == "/andromeda" || p.starts_with("/andromeda/"))
            {
                return Some(format!("cgroup {path} belongs to the privileged helper"));
            }
        }
        Err(_) => return Some(format!("/proc/{pid}/cgroup cannot be read")),
    }
    // 3.
    let mut current = (pid, first);
    for _ in 0..MAX_ANCESTORS {
        let (at, text) = &current;
        if let Some(uid) = field(text, "Uid:")
            .into_iter()
            .take(2)
            .find(|uid| agents.contains(uid))
        {
            return Some(format!("process {at} runs as uid {uid}"));
        }
        match field(text, "PPid:").first() {
            Some(&parent) if parent > 1 => {
                let parent = i32::try_from(parent).ok()?;
                let Some(text) = status(parent) else {
                    return Some(format!("/proc/{parent} cannot be read"));
                };
                current = (parent, text);
            }
            // PID 1, or outside this PID namespace (0): the walk ends.
            _ => break,
        }
    }
    // 4.
    let tty = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| {
            // After the command in parentheses: state, ppid, pgrp, session,
            // tty_nr.
            let rest = &stat[stat.rfind(')')? + 1..];
            rest.split_whitespace().nth(4)?.parse::<u32>().ok()
        });
    if let Some(n) = tty.and_then(pts_number) {
        let path = format!("/dev/pts/{n}");
        if let Ok(meta) = std::fs::metadata(&path)
            && agents.contains(&meta.uid())
        {
            return Some(format!(
                "controlling tty {path} owned by uid {}",
                meta.uid()
            ));
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)] // the Linux check's signature
fn check(_pid: i32, _agents: &[u32]) -> Option<String> {
    Some("the origin check is not available on this platform".into())
}

/// The numbers after `name` in a `/proc/<pid>/status` line.
#[cfg(target_os = "linux")]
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
