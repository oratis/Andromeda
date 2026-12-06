//! Whether this process runs with `no_new_privs` (F04 §6.2.2 check 5).
//!
//! Every process the privileged helper starts for the agent runs with the
//! flag, it is inherited and can never be cleared, so andromedad refuses
//! an approval decision from any process that has it. An operator's shell
//! has it only when its own environment sets it: a container started with
//! `--security-opt no-new-privileges` (its `docker exec` shells inherit
//! it), or a terminal launched from a systemd unit with
//! `NoNewPrivileges=`. `doctor` and the refusal of a decision say so.
//!
//! The CLI never sets the flag on itself: nothing here, or anywhere in the
//! CLI, calls `prctl(PR_SET_NO_NEW_PRIVS)` (tested through the binary).

/// `NoNewPrivs` in a `/proc/<pid>/status` text; `None` without the line
/// (a kernel before 4.10, which andromedad refuses as well).
pub(crate) fn in_status(status: &str) -> Option<bool> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("NoNewPrivs:"))
        .and_then(|value| value.trim().parse::<u8>().ok())
        .map(|value| value != 0)
}

/// This process's `/proc/self/status`; `None` where there is no `/proc`
/// (not Linux).
pub(crate) fn own_status() -> Option<String> {
    std::fs::read_to_string("/proc/self/status").ok()
}

/// Whether this process runs with `no_new_privs`: `None` when it cannot
/// be told.
pub(crate) fn own() -> Option<bool> {
    own_status().as_deref().and_then(in_status)
}

#[cfg(test)]
mod tests {
    use super::in_status;

    #[test]
    fn reads_the_flag_and_only_the_flag() {
        assert_eq!(
            in_status("Name:\tbash\nNoNewPrivs:\t1\nSeccomp:\t0\n"),
            Some(true)
        );
        assert_eq!(in_status("NoNewPrivs:\t0\n"), Some(false));
        assert_eq!(in_status("Name:\tbash\nSeccomp:\t0\n"), None);
        assert_eq!(in_status("NoNewPrivs:\tx\n"), None);
        assert_eq!(in_status("XNoNewPrivs:\t1\n"), None);
    }
}
