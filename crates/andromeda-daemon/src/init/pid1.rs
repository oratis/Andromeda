//! `andromeda-init` as PID 1 (T04 §4.11 steps 4–8): start the privileged
//! helper and wait for its socket, start `andromedad`, reap every child,
//! forward TERM and INT, restart by [`RestartPolicy`], and on TERM stop
//! everything within the grace period and exit with `andromedad`'s status.
//!
//! The processes come from a [`Starter`], so the loop runs the same with
//! the real binaries and in tests. Children are reaped with `waitpid`; as
//! PID 1 every child is reaped (`wait(-1)`), orphans included, and only
//! the two known ones are acted on.

use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use rustix::process::{Pid, Signal, WaitOptions, kill_process};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::Instant;

use super::restart::{Ended, Next, RestartPolicy};

/// How a failed start of `andromedad` counts for the restart policy: as
/// an exit with the launcher's own failure status (T06 §4.5.1).
pub const START_FAILED: i32 = 125;

#[derive(Debug, Clone)]
pub struct Pid1Config {
    /// Root: the helper is started first (step 4). Without root the helper
    /// is skipped and `andromedad` runs unprivileged (T04 §4.11).
    pub privileged: bool,
    /// PID 1: reap every child (`wait(-1)`), orphans included. Tests
    /// reap only their own children.
    pub reap_orphans: bool,
    /// Step 8: KILL every process left at the end ([`kill_others`]), which
    /// also refuses unless this process is PID 1.
    pub kill_remaining: bool,
    /// `config.spawner_socket()`: `[spawner] socket` when set.
    pub spawner_socket: PathBuf,
    /// Who owns the helper's socket: the kernel account, which the helper
    /// hands it to (T06 §4.2 step 8), not root.
    pub socket_owner: u32,
    pub socket_wait: Duration,
    /// Step 8: how long `andromedad` gets after the forwarded signal.
    pub stop_wait: Duration,
    /// The restart backoff's unit (one second).
    pub backoff_unit: Duration,
}

impl Pid1Config {
    /// `kernel_uid`: the kernel account's (`Owners::kernel`), whom the
    /// helper hands its socket to.
    #[must_use]
    pub fn new(privileged: bool, spawner_socket: PathBuf, kernel_uid: u32) -> Self {
        Self {
            privileged,
            reap_orphans: true,
            kill_remaining: true,
            spawner_socket,
            socket_owner: kernel_uid,
            socket_wait: Duration::from_secs(30),
            stop_wait: Duration::from_secs(30),
            backoff_unit: Duration::from_secs(1),
        }
    }
}

/// Starts the two processes; each returns the child's PID.
pub trait Starter: Send + Sync {
    /// Step 4: `andromeda-sandbox spawner`.
    ///
    /// # Errors
    /// The program cannot be started.
    fn helper(&self) -> io::Result<u32>;
    /// Step 5: `andromedad`.
    ///
    /// # Errors
    /// The program cannot be started.
    fn daemon(&self) -> io::Result<u32>;
}

/// What happened, for the log (and the tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Started(&'static str, u32),
    Exited(&'static str, Ended),
    StartFailed(&'static str, String),
    Restarting(Duration),
    Holding(String),
    Stopping,
}

#[derive(Debug, Clone, Copy)]
struct Running {
    pid: u32,
    since: Instant,
}

struct Loop<'a> {
    cfg: &'a Pid1Config,
    starter: &'a dyn Starter,
    log: &'a mut (dyn FnMut(Event) + Send),
    helper: Option<Running>,
    daemon: Option<Running>,
    policy: RestartPolicy,
    restart_at: Option<Instant>,
    /// The helper went: `andromedad`'s exit that follows is not its own
    /// failure.
    both: bool,
    /// `andromedad` is not restarted any more (step 7).
    held: bool,
    stopping: bool,
    last: Option<Ended>,
}

fn ended(status: rustix::process::WaitStatus) -> Option<Ended> {
    status
        .exit_status()
        .map(Ended::Code)
        .or_else(|| status.terminating_signal().map(Ended::Signal))
}

/// The helper's socket is in place as the helper leaves it (T06 §4.2
/// step 8): a socket (not followed through a link), mode 0600, owned by
/// `owner` (the kernel account).
#[must_use]
pub fn socket_ready(path: &std::path::Path, owner: u32) -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.file_type().is_socket() && m.uid() == owner && m.mode() & 0o777 == 0o600)
}

fn signal_to(pid: u32, sig: Signal) {
    if let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) {
        let _ = kill_process(pid, sig);
    }
}

impl Loop<'_> {
    fn known(&self) -> Vec<u32> {
        self.helper
            .iter()
            .chain(&self.daemon)
            .map(|r| r.pid)
            .collect()
    }

    /// Every child that ended, without blocking.
    fn reap(&self) -> Vec<(u32, Ended)> {
        let mut out = Vec::new();
        if self.cfg.reap_orphans {
            while let Ok(Some((pid, status))) = rustix::process::wait(WaitOptions::NOHANG) {
                if let Some(e) = ended(status) {
                    out.push((pid.as_raw_nonzero().get().unsigned_abs(), e));
                }
            }
        } else {
            for pid in self.known() {
                let Some(p) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
                    continue;
                };
                if let Ok(Some((_, status))) =
                    rustix::process::waitpid(Some(p), WaitOptions::NOHANG)
                    && let Some(e) = ended(status)
                {
                    out.push((pid, e));
                }
            }
        }
        out
    }

    fn schedule(&mut self, next: Next) {
        match next {
            Next::Restart(after) => {
                (self.log)(Event::Restarting(after));
                self.restart_at = Some(Instant::now() + after);
            }
            Next::Hold(reason) => {
                (self.log)(Event::Holding(reason));
                self.held = true;
                self.restart_at = None;
            }
        }
    }

    fn exited(&mut self, pid: u32, how: Ended) {
        if self.daemon.is_some_and(|d| d.pid == pid) {
            let ran = self
                .daemon
                .take()
                .map_or(Duration::ZERO, |d| d.since.elapsed());
            (self.log)(Event::Exited("andromedad", how));
            self.last = Some(how);
            if self.stopping {
                return;
            }
            if std::mem::take(&mut self.both) {
                // It went because the helper did. If the helper's restart
                // already came (it left `andromedad` alone, still running),
                // nothing else starts it again: start now.
                if !self.held && self.restart_at.is_none() {
                    self.restart_at = Some(Instant::now());
                }
                return;
            }
            let next = self.policy.after(how, ran);
            self.schedule(next);
        } else if self.helper.is_some_and(|h| h.pid == pid) {
            let ran = self
                .helper
                .take()
                .map_or(Duration::ZERO, |h| h.since.elapsed());
            (self.log)(Event::Exited("helper", how));
            if self.stopping {
                return;
            }
            // Both restart together (step 7).
            if let Some(d) = self.daemon {
                self.both = true;
                signal_to(d.pid, Signal::TERM);
            }
            let next = self.policy.after_helper(how, ran);
            self.schedule(next);
        }
        // Anything else is an orphan reaped as PID 1.
    }

    /// Start what is not running: the helper (and its socket) first.
    async fn start(&mut self) {
        if self.cfg.privileged && self.helper.is_none() {
            let _ = std::fs::remove_file(&self.cfg.spawner_socket);
            match self.starter.helper() {
                Ok(pid) => {
                    (self.log)(Event::Started("helper", pid));
                    self.helper = Some(Running {
                        pid,
                        since: Instant::now(),
                    });
                }
                Err(e) => {
                    (self.log)(Event::StartFailed("helper", e.to_string()));
                    let next = self.policy.after_helper(Ended::Code(127), Duration::ZERO);
                    return self.schedule(next);
                }
            }
            let deadline = Instant::now() + self.cfg.socket_wait;
            while !socket_ready(&self.cfg.spawner_socket, self.cfg.socket_owner) {
                if Instant::now() >= deadline || self.helper.is_none() {
                    (self.log)(Event::StartFailed(
                        "helper",
                        "its socket did not appear".into(),
                    ));
                    if let Some(h) = self.helper {
                        signal_to(h.pid, Signal::KILL);
                    }
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                for (pid, how) in self.reap() {
                    self.exited(pid, how);
                }
            }
        }
        if self.daemon.is_none() && self.restart_at.is_none() && !self.held {
            match self.starter.daemon() {
                Ok(pid) => {
                    (self.log)(Event::Started("andromedad", pid));
                    self.daemon = Some(Running {
                        pid,
                        since: Instant::now(),
                    });
                }
                Err(e) => {
                    // Counted as an exit with the launcher's failure status
                    // (T06 §4.5.1): a launch that timed out under load, or
                    // whose spec a stray helper removed, starts on a later
                    // try; one that never can is held after five in a row,
                    // like any andromedad that keeps failing (#278 review).
                    (self.log)(Event::StartFailed("andromedad", e.to_string()));
                    let next = self.policy.after(Ended::Code(START_FAILED), Duration::ZERO);
                    self.schedule(next);
                }
            }
        }
    }

    /// Wait until `pid` is gone or `until`, reaping as it goes.
    async fn wait_for(&mut self, gone: impl Fn(&Self) -> bool, until: Instant) {
        while !gone(self) && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(20)).await;
            for (pid, how) in self.reap() {
                self.exited(pid, how);
            }
        }
    }

    /// Step 8.
    async fn stop(&mut self, sig: Signal) -> u8 {
        (self.log)(Event::Stopping);
        self.stopping = true;
        self.restart_at = None;
        if let Some(d) = self.daemon {
            signal_to(d.pid, sig);
            let until = Instant::now() + self.cfg.stop_wait;
            self.wait_for(|s| s.daemon.is_none(), until).await;
        }
        if let Some(h) = self.helper {
            signal_to(h.pid, Signal::TERM);
            let until = Instant::now() + Duration::from_secs(5);
            self.wait_for(|s| s.helper.is_none(), until).await;
        }
        for pid in self.known() {
            signal_to(pid, Signal::KILL);
        }
        if self.cfg.kill_remaining {
            // Refused unless PID 1: nothing else is killed.
            let _ = kill_others();
        }
        let until = Instant::now() + Duration::from_secs(2);
        self.wait_for(|s| s.known().is_empty(), until).await;
        match self.last {
            Some(Ended::Code(c)) => u8::try_from(c).unwrap_or(1),
            Some(Ended::Signal(s)) => u8::try_from(128 + s).unwrap_or(1),
            // `andromedad` never ran (held, or stopped first): ended by
            // the signal, as a shell reports it.
            None => u8::try_from(128 + sig.as_raw()).unwrap_or(1),
        }
    }
}

/// [`kill_others`] refused: this process is not PID 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotPid1;

/// Step 8, as PID 1: KILL every process left in the container; returns how
/// many were signalled. Refused anywhere but PID 1: only there is every
/// process it can see its own (a PID namespace of its own). Run by
/// anyone else, on a host, it would KILL every process the caller may
/// signal, a desktop session included.
///
/// # Errors
/// [`NotPid1`]: nothing is signalled.
pub fn kill_others() -> Result<usize, NotPid1> {
    kill_others_as(rustix::process::getpid(), |pid| {
        signal_to(pid, Signal::KILL);
    })
}

/// [`kill_others`] for the process `me`, with `kill` doing the signalling.
fn kill_others_as(me: Pid, kill: impl FnMut(u32)) -> Result<usize, NotPid1> {
    if !me.is_init() {
        return Err(NotPid1);
    }
    let others: Vec<u32> = running().into_iter().filter(|&p| p != 1).collect();
    others.iter().copied().for_each(kill);
    Ok(others.len())
}

/// The processes in `/proc` (none where there is no `/proc`).
fn running() -> Vec<u32> {
    #[cfg(target_os = "linux")]
    if let Ok(entries) = std::fs::read_dir("/proc") {
        return entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok()))
            .collect();
    }
    Vec::new()
}

/// Run until `stop` resolves with the signal to forward, then stop
/// everything and return the exit status (`andromedad`'s).
///
/// # Errors
/// The SIGCHLD handler cannot be installed.
pub async fn run(
    cfg: &Pid1Config,
    starter: &dyn Starter,
    stop: impl Future<Output = Signal>,
    log: &mut (dyn FnMut(Event) + Send),
) -> io::Result<u8> {
    // Before anything is started, so no exit is missed.
    let mut child = signal(SignalKind::child())?;
    let mut l = Loop {
        cfg,
        starter,
        log,
        helper: None,
        daemon: None,
        policy: RestartPolicy::with_unit(cfg.backoff_unit),
        restart_at: None,
        both: false,
        held: false,
        stopping: false,
        last: None,
    };
    l.start().await;
    tokio::pin!(stop);
    // SIGCHLD can coalesce; a slow tick catches anything it hid.
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        let restart = l.restart_at;
        tokio::select! {
            sig = &mut stop => return Ok(l.stop(sig).await),
            _ = child.recv() => {}
            _ = tick.tick() => {}
            () = tokio::time::sleep_until(restart.unwrap_or_else(Instant::now)), if restart.is_some() => {
                l.restart_at = None;
                l.start().await;
                continue;
            }
        }
        for (pid, how) in l.reap() {
            l.exited(pid, how);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not PID 1 (a test, or init started under another init): refused,
    /// and nothing is signalled. The signalling is a recorder here, so a
    /// regression cannot reach a real process.
    #[test]
    fn killing_the_rest_is_refused_unless_pid_1() {
        let me = rustix::process::getpid();
        assert!(!me.is_init(), "the tests do not run as PID 1");
        let mut chosen = Vec::new();
        assert_eq!(kill_others_as(me, |p| chosen.push(p)), Err(NotPid1));
        assert_eq!(chosen, Vec::<u32>::new());
        // As PID 1 every other process is chosen: here (not PID 1) only
        // recorded, never signalled.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let init = Pid::from_raw(1).unwrap();
        let n = kill_others_as(init, |p| chosen.push(p)).unwrap();
        assert_eq!(n, chosen.len());
        assert!(!chosen.contains(&1));
        if cfg!(target_os = "linux") {
            assert!(chosen.contains(&child.id()), "{chosen:?}");
            assert!(chosen.contains(&std::process::id()));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}
