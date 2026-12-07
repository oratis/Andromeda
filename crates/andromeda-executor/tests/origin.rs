#![cfg(unix)]
//! The origin check of a decision (F04 §6.2.2), over a fake `/proc` and
//! `/dev/pts` so every check, and every way of failing closed, is tested on
//! any platform (#287 review). Moved here with the check (#305).

use std::fs;
use std::path::Path;

use andromeda_executor::origin::{MAX_ANCESTORS, OriginFacts, Roots, agent_surface_in, pts_number};

/// A directory removed when dropped.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "andromeda-origin-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const AGENT: u32 = 1000;
const OPERATOR: u32 = 1001;
const START: u64 = 777_000;

/// A process in the fake `/proc`: its parent, UIDs, controlling terminal,
/// cgroup, login UID and `NoNewPrivs` (`None`: no such line).
struct Proc<'a> {
    pid: i32,
    ppid: i32,
    uid: u32,
    euid: u32,
    tty: u32,
    cgroup: &'a str,
    loginuid: Option<&'a str>,
    nnp: Option<u8>,
}

impl Default for Proc<'_> {
    fn default() -> Self {
        Self {
            pid: 500,
            ppid: 1,
            uid: OPERATOR,
            euid: OPERATOR,
            tty: 0,
            cgroup: "0::/user.slice/session-3.scope",
            loginuid: Some("1001"),
            nnp: Some(0),
        }
    }
}

fn write(root: &Path, p: &Proc<'_>) {
    let dir = root.join("proc").join(p.pid.to_string());
    fs::create_dir_all(&dir).unwrap();
    // Fields 3–22; the command holds a space and a parenthesis.
    let mut fields = vec![
        "S".to_owned(),
        p.ppid.to_string(),
        "1".into(),
        "1".into(),
        p.tty.to_string(),
    ];
    fields.extend((8..=21).map(|_| "0".to_owned()));
    fields.push(START.to_string());
    fields.extend((23..=30).map(|_| "0".to_owned()));
    fs::write(
        dir.join("stat"),
        format!("{} (andro meda) x) {}\n", p.pid, fields.join(" ")),
    )
    .unwrap();
    let nnp = p
        .nnp
        .map_or(String::new(), |n| format!("NoNewPrivs:\t{n}\n"));
    fs::write(
        dir.join("status"),
        format!(
            "Name:\tandromeda\nPPid:\t{}\nUid:\t{}\t{}\t{}\t{}\n{nnp}",
            p.ppid, p.uid, p.euid, p.euid, p.euid
        ),
    )
    .unwrap();
    fs::write(dir.join("cgroup"), format!("{}\n", p.cgroup)).unwrap();
    if let Some(login) = p.loginuid {
        fs::write(dir.join("loginuid"), login).unwrap();
    }
}

fn roots(root: &Path) -> Roots {
    fs::create_dir_all(root.join("pts")).unwrap();
    Roots {
        proc: root.join("proc"),
        pts: root.join("pts"),
    }
}

/// The agents' UIDs, with the helper's spawn cgroups under `/andromeda`
/// as a delegated helper would report it.
fn facts(agents: &[u32]) -> OriginFacts {
    OriginFacts {
        agents: agents.to_vec(),
        cgroup_base: Some("/sys/fs/cgroup/andromeda".into()),
    }
}

fn check(root: &Path, agents: &[u32]) -> Option<String> {
    agent_surface_in(&roots(root), Some(500), Some(START), &facts(agents))
}

/// The operator's own shell passes; each check refuses what it is for.
#[test]
fn each_check_refuses_what_it_is_for() {
    // A clean operator process under PID 1.
    let dir = TempDir::new();
    write(dir.path(), &Proc::default());
    assert_eq!(check(dir.path(), &[AGENT]), None);

    // 2. In the helper's cgroup subtree, whatever else.
    let dir = TempDir::new();
    write(
        dir.path(),
        &Proc {
            cgroup: "0::/andromeda/agent/x",
            ..Proc::default()
        },
    );
    assert!(
        check(dir.path(), &[AGENT])
            .unwrap()
            .contains("privileged helper")
    );

    // 3. A login of the agent's, kept across su and setsid.
    let dir = TempDir::new();
    write(
        dir.path(),
        &Proc {
            loginuid: Some("1000"),
            ..Proc::default()
        },
    );
    assert!(
        check(dir.path(), &[AGENT])
            .unwrap()
            .contains("login of uid 1000")
    );
    // No login at all (4294967295) is no one's.
    let dir = TempDir::new();
    write(
        dir.path(),
        &Proc {
            loginuid: Some("4294967295"),
            ..Proc::default()
        },
    );
    assert_eq!(check(dir.path(), &[AGENT]), None);
    // A kernel without login UIDs: the check is skipped.
    let dir = TempDir::new();
    write(
        dir.path(),
        &Proc {
            loginuid: None,
            ..Proc::default()
        },
    );
    assert_eq!(check(dir.path(), &[AGENT]), None);

    // 4. An ancestor two levels up runs as the agent (effective UID only).
    let dir = TempDir::new();
    write(
        dir.path(),
        &Proc {
            ppid: 400,
            ..Proc::default()
        },
    );
    write(
        dir.path(),
        &Proc {
            pid: 400,
            ppid: 300,
            uid: 0,
            euid: 0,
            ..Proc::default()
        },
    );
    write(
        dir.path(),
        &Proc {
            pid: 300,
            ppid: 1,
            uid: OPERATOR,
            euid: AGENT,
            ..Proc::default()
        },
    );
    assert!(
        check(dir.path(), &[AGENT])
            .unwrap()
            .contains("process 300 runs as uid 1000")
    );
}

/// Check 5: the controlling terminal `/dev/pts/3` belongs to the agent (here the
/// test's own UID stands in for the agent's). The process itself runs, and
/// logged in, as some other UID, so only the terminal gives it away (a CI
/// runner's own UID may be `OPERATOR`, a workstation's `AGENT`).
#[test]
fn check_5_refuses_the_agents_terminal() {
    // The effective UID: the owner of a directory this process just made.
    let me = std::os::unix::fs::MetadataExt::uid(&fs::metadata(TempDir::new().path()).unwrap());
    let other = if me == OPERATOR {
        OPERATOR + 1
    } else {
        OPERATOR
    };
    let login = other.to_string();
    let dir = TempDir::new();
    write(
        dir.path(),
        &Proc {
            tty: (136 << 8) | 3,
            uid: other,
            euid: other,
            loginuid: Some(&login),
            ..Proc::default()
        },
    );
    let r = roots(dir.path());
    fs::write(r.pts.join("3"), b"").unwrap();
    let evidence = agent_surface_in(&r, Some(500), Some(START), &facts(&[me])).unwrap();
    assert!(
        evidence.contains("controlling tty /dev/pts/3 owned by uid"),
        "{evidence}"
    );
    // Owned by someone who is not the agent: nothing gives it away.
    let stranger = if me == 2000 { 2001 } else { 2000 };
    assert_eq!(
        agent_surface_in(&r, Some(500), Some(START), &facts(&[stranger])),
        None
    );
}

/// What cannot be shown is refused: an unknown PID, a PID another process
/// now holds, an unreadable entry, a parent that cannot be read, a deeper
/// ancestry than the walk goes, a terminal that cannot be looked at.
#[test]
fn what_cannot_be_shown_is_refused() {
    for pid in [None, Some(0), Some(-5)] {
        assert!(
            agent_surface_in(&Roots::system(), pid, Some(START), &facts(&[])).is_some(),
            "{pid:?}"
        );
    }
    let dir = TempDir::new();
    write(dir.path(), &Proc::default());
    let r = roots(dir.path());
    // Reused: another start time than at accept, or none taken.
    for start in [Some(START + 1), None] {
        let evidence = agent_surface_in(&r, Some(500), start, &facts(&[AGENT])).unwrap();
        assert!(
            evidence.contains("not the one that connected"),
            "{evidence}"
        );
    }
    // Gone.
    assert!(agent_surface_in(&r, Some(501), Some(START), &facts(&[AGENT])).is_some());

    for missing in ["status", "cgroup"] {
        let dir = TempDir::new();
        write(dir.path(), &Proc::default());
        fs::remove_file(dir.path().join("proc/500").join(missing)).unwrap();
        assert!(check(dir.path(), &[AGENT]).is_some(), "{missing}");
    }
    let dir = TempDir::new();
    write(
        dir.path(),
        &Proc {
            loginuid: Some("nobody"),
            ..Proc::default()
        },
    );
    assert!(check(dir.path(), &[AGENT]).is_some());

    // A parent that cannot be read.
    let dir = TempDir::new();
    write(
        dir.path(),
        &Proc {
            ppid: 400,
            ..Proc::default()
        },
    );
    assert!(
        check(dir.path(), &[AGENT])
            .unwrap()
            .contains("/proc/400 cannot be read")
    );

    // An ancestry deeper than the walk: refused, not allowed.
    let dir = TempDir::new();
    let depth = i32::try_from(MAX_ANCESTORS).unwrap() + 2;
    for n in 0..depth {
        let pid = 500 - n;
        write(
            dir.path(),
            &Proc {
                pid,
                ppid: pid - 1,
                ..Proc::default()
            },
        );
    }
    assert!(check(dir.path(), &[AGENT]).unwrap().contains("ancestors"));

    // A pty whose device cannot be looked at.
    let dir = TempDir::new();
    write(
        dir.path(),
        &Proc {
            tty: (136 << 8) | 9,
            ..Proc::default()
        },
    );
    assert!(
        check(dir.path(), &[AGENT])
            .unwrap()
            .contains("/dev/pts/9 cannot be read")
    );
}

/// `tty_nr` to `/dev/pts/N`: Unix 98 pty majors 136–143, the minor split
/// across the low and high bits; any other terminal is not a pty.
#[test]
fn pty_numbers_decode() {
    assert_eq!(pts_number((136 << 8) | 3), Some(3));
    assert_eq!(pts_number((137 << 8) | 5), Some(261));
    assert_eq!(pts_number((136 << 8) | 0x2c | (0x100 << 12)), Some(300));
    assert_eq!(pts_number((4 << 8) | 1), None, "/dev/tty1");
    assert_eq!(pts_number(0), None, "no terminal");
}

/// The real check on Linux: this test's own process, judged with its own
/// UID as the agent's, is refused. (Elsewhere `andromedad` refuses every
/// decision without running it.)
#[cfg(target_os = "linux")]
#[test]
fn the_real_check() {
    let me = i32::try_from(std::process::id()).unwrap();
    let start = andromeda_executor::origin::start_time(Some(me));
    let uid = rustix::process::getuid().as_raw();
    let evidence = agent_surface_in(&Roots::system(), Some(me), start, &facts(&[uid]));
    // Its own UID, or a login of it (a logged-in machine), or the
    // `no_new_privs` of a sandboxed runner.
    let evidence = evidence.unwrap();
    assert!(
        evidence.contains(&format!("uid {uid}")) || evidence.contains("no_new_privs"),
        "{evidence}"
    );
    assert!(start.is_some());
}

/// Check 2 judges the cgroup by the base the helper reports, component by
/// component (#305): a spawn's leaf strictly below it is refused, wherever
/// the base is; the helper's own cgroup and its `supervisor` cgroup are
/// not spawns; a sibling whose name merely starts like the base is not
/// below it. Without a base (cgroups not delegated, or no handshake yet)
/// the cgroup is no evidence at all.
#[test]
fn check_2_follows_the_helpers_base() {
    let judged = |cgroup: &str, base: Option<&str>| {
        let dir = TempDir::new();
        write(
            dir.path(),
            &Proc {
                cgroup,
                ..Proc::default()
            },
        );
        let facts = OriginFacts {
            agents: vec![AGENT],
            cgroup_base: base.map(str::to_owned),
        };
        agent_surface_in(&roots(dir.path()), Some(500), Some(START), &facts)
    };
    let auto = Some("/sys/fs/cgroup/andromeda-test-1");
    assert!(judged("0::/andromeda-test-1/services/web", auto).is_some());
    assert!(judged("0::/andromeda-test-1/exec/3f0c", Some("/andromeda-test-1")).is_some());
    assert_eq!(
        judged("0::/andromeda-test-1", auto),
        None,
        "the helper's own"
    );
    assert_eq!(judged("0::/andromeda-test-1/supervisor", auto), None);
    assert_eq!(
        judged("0::/andromeda-test-10/exec/x", auto),
        None,
        "a sibling"
    );
    assert_eq!(
        judged("0::/andromeda/exec/x", None),
        None,
        "no base, no evidence"
    );
    // The VM unit: the helper's delegated unit cgroup.
    let unit = Some("/sys/fs/cgroup/system.slice/andromeda-spawner.service");
    assert!(judged("0::/system.slice/andromeda-spawner.service/exec/1", unit).is_some());
    assert_eq!(judged("0::/system.slice/sshd.service", unit), None);
    // A base that is the cgroup root (not delegated, default Docker): not
    // applicable, whatever the process's cgroup.
    for root in ["/sys/fs/cgroup", "/sys/fs/cgroup/", "/"] {
        for cgroup in ["0::/", "0::/user.slice/session-3.scope", "0::/exec/1"] {
            assert_eq!(judged(cgroup, Some(root)), None, "{root} {cgroup}");
        }
    }
}

/// Check 4a (coordinator, 2026-12-06): a process running with
/// `no_new_privs`, as every spawn of the helper does, is refused, and so
/// is one with such an ancestor; reparented to init by `setsid -f`, a
/// spawn's descendant still has the flag (it is inherited and never
/// cleared). A status without the field refuses. An operator's shell has
/// it clear and passes.
#[test]
fn check_4a_refuses_no_new_privs() {
    let judged = |procs: &[Proc<'_>]| {
        let dir = TempDir::new();
        for p in procs {
            write(dir.path(), p);
        }
        check(dir.path(), &[AGENT])
    };
    assert_eq!(judged(&[Proc::default()]), None, "an operator's shell");
    // A spawn's `setsid -f` grandchild: reparented to init, still flagged.
    let evidence = judged(&[Proc {
        nnp: Some(1),
        ..Proc::default()
    }])
    .unwrap();
    assert!(
        evidence.contains("process 500 runs with no_new_privs"),
        "{evidence}"
    );
    // An ancestor runs with it.
    let evidence = judged(&[
        Proc {
            ppid: 400,
            ..Proc::default()
        },
        Proc {
            pid: 400,
            ppid: 1,
            nnp: Some(1),
            ..Proc::default()
        },
    ])
    .unwrap();
    assert!(
        evidence.contains("process 400 runs with no_new_privs"),
        "{evidence}"
    );
    // No such line: refused, never assumed clear.
    let evidence = judged(&[Proc {
        nnp: None,
        ..Proc::default()
    }])
    .unwrap();
    assert!(evidence.contains("has no NoNewPrivs"), "{evidence}");
    let evidence = judged(&[
        Proc {
            ppid: 400,
            ..Proc::default()
        },
        Proc {
            pid: 400,
            ppid: 1,
            nnp: None,
            ..Proc::default()
        },
    ])
    .unwrap();
    assert!(
        evidence.contains("/proc/400/status has no NoNewPrivs"),
        "{evidence}"
    );
}
