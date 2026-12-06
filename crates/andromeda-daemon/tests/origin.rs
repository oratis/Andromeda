//! The origin check of a decision (F04 §6.2.2).

use andromeda_daemon::origin::{agent_surface, pts_number};

/// `tty_nr` to `/dev/pts/N`: Unix 98 pty majors 136–143, the minor split
/// across the low and high bits; any other terminal is not a pty.
#[test]
fn pty_numbers_decode() {
    assert_eq!(pts_number((136 << 8) | 3), Some(3));
    assert_eq!(pts_number((137 << 8) | 5), Some(261));
    // Minor 300: 44 in the low byte, 256 in the high bits.
    assert_eq!(pts_number((136 << 8) | 0x2c | (0x100 << 12)), Some(300));
    assert_eq!(pts_number((4 << 8) | 1), None, "/dev/tty1");
    assert_eq!(pts_number(0), None, "no terminal");
}

/// What cannot be shown is refused: no PID, or one that is not a process.
#[test]
fn an_unknown_peer_is_refused() {
    for pid in [None, Some(0), Some(-5)] {
        assert!(agent_surface(pid, &[]).is_some(), "{pid:?}");
    }
    assert!(agent_surface(Some(i32::MAX), &[]).is_some());
}

/// Linux: a process running as one of the agents' UIDs (here this test's
/// own UID stands in) is refused, with the evidence; the same process is
/// accepted when its UID is no agent's.
#[cfg(target_os = "linux")]
#[test]
fn an_agent_process_is_refused() {
    let me = i32::try_from(std::process::id()).unwrap();
    let uid = rustix::process::getuid().as_raw();
    let evidence = agent_surface(Some(me), &[uid]).expect("refused");
    assert!(
        evidence.contains(&format!("runs as uid {uid}")),
        "{evidence}"
    );
    assert_eq!(agent_surface(Some(me), &[u32::MAX - 7]), None);
}

/// Elsewhere the check cannot be made, so it refuses.
#[cfg(not(target_os = "linux"))]
#[test]
fn elsewhere_every_decision_is_refused() {
    let me = i32::try_from(std::process::id()).unwrap();
    let evidence = agent_surface(Some(me), &[]).expect("refused");
    assert!(evidence.contains("not available"), "{evidence}");
}
