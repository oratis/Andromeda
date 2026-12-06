#![cfg(target_os = "linux")]
//! The origin check (F04 §6.2.2) against live processes, through the
//! function `andromedad` itself calls ([`agent_surface`], reading the real
//! `/proc`), not a fake tree (#287 re-review). What these pin is check 4's
//! `no_new_privs` part, the one that holds in every v0.2.0 deployment: a
//! process running with the flag, as every spawn of the privileged helper
//! does, is refused even after `setsid -f` has taken it out of its session
//! and reparented it; a process started without the flag passes. Every
//! other check and way of failing closed is in `origin.rs`, over a fake
//! `/proc`.

use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, Stdio};

use andromeda_daemon::origin::{OriginFacts, agent_surface, start_time};
use rustix::process::{Pid, Signal, kill_process};

/// A UID no account has. As the agents' UID, no UID, login or terminal
/// check can hit, so what refuses is `no_new_privs` alone.
const NO_ONE: u32 = 4_000_000_000;

/// No cgroup base either: check 2 has no evidence, as in the default
/// container.
fn facts() -> OriginFacts {
    OriginFacts {
        agents: vec![NO_ONE],
        cgroup_base: None,
    }
}

/// Kills, when dropped, a process the test started (and reaps it when it is
/// the test's own child).
enum Running {
    Child(Child),
    Orphan(i32),
}

impl Drop for Running {
    fn drop(&mut self) {
        match self {
            Self::Child(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            Self::Orphan(pid) => {
                if let Some(pid) = Pid::from_raw(*pid) {
                    let _ = kill_process(pid, Signal::KILL);
                }
            }
        }
    }
}

/// The value of `name` in `/proc/<pid>/status`.
fn status(pid: i32, name: &str) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix(name))
        .unwrap_or_else(|| panic!("/proc/{pid}/status has no {name}"))
        .trim()
        .to_owned()
}

/// Fields 3 onwards of `/proc/<pid>/stat` (state, ppid, pgrp, session,
/// `tty_nr`, …): after the command name, which may hold spaces.
fn stat(pid: i32) -> Vec<String> {
    let line = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    line[line.rfind(')').unwrap() + 1..]
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

fn own_pid() -> i32 {
    i32::try_from(std::process::id()).unwrap()
}

/// A spawn's `setsid -f` grandchild. The spawn starts under `no_new_privs`
/// (set on the thread that starts it, as the helper sets it before
/// `execve`); its grandchild leaves for a session of its own, without a
/// controlling terminal, and is reparented when the spawn has exited. It is
/// refused for the flag, on the process itself, before the walk reaches a
/// parent.
#[test]
fn a_flagged_spawns_detached_grandchild_is_refused() {
    let mut spawn = std::thread::spawn(|| {
        rustix::thread::set_no_new_privs(true).unwrap();
        Command::new("sh")
            .args(["-c", "setsid -f sh -c 'echo $$; exec sleep 30'"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    })
    .join()
    .unwrap();
    let mut line = String::new();
    BufReader::new(spawn.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let pid: i32 = line.trim().parse().unwrap();
    let _grandchild = Running::Orphan(pid);
    assert!(spawn.wait().unwrap().success());

    // The scenario of F04 §6.2 #6: no longer below the spawn or this test,
    // a session leader, no controlling terminal; the flag kept.
    let parent: i32 = status(pid, "PPid:").parse().unwrap();
    assert!(parent != own_pid() && parent != i32::try_from(spawn.id()).unwrap());
    let fields = stat(pid);
    assert_eq!(fields[3], pid.to_string(), "its own session");
    assert_eq!(fields[4], "0", "no controlling terminal");
    assert_eq!(status(pid, "NoNewPrivs:"), "1");

    let start = start_time(Some(pid));
    assert!(start.is_some());
    let evidence = agent_surface(Some(pid), start, &facts()).expect("refused");
    assert!(
        evidence.starts_with(&format!("process {pid} runs with no_new_privs")),
        "{evidence}"
    );
}

/// A process started here without the flag passes: the whole live ancestry
/// is walked (this test, the harness that ran it, up to PID 1 or the edge
/// of the PID namespace) and nothing refuses. Skipped when this test itself
/// runs with `no_new_privs` (a sandboxed runner, a container started with
/// no-new-privileges), which every process it starts inherits.
#[test]
fn a_process_started_without_the_flag_passes() {
    if status(own_pid(), "NoNewPrivs:") != "0" {
        eprintln!("skipped: this test runs with no_new_privs");
        return;
    }
    let child = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let pid = i32::try_from(child.id()).unwrap();
    let _child = Running::Child(child);
    assert_eq!(status(pid, "NoNewPrivs:"), "0");
    let start = start_time(Some(pid));
    assert!(start.is_some());
    assert_eq!(agent_surface(Some(pid), start, &facts()), None);
}
