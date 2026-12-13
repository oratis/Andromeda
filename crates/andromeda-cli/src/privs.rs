//! Whether this process runs with `no_new_privs` (F04 §6.2.2 check 4(a)).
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

/// What the chain from this process up to PID 1 says, walked as
/// andromedad's origin check walks it (#287): this process, then each
/// parent by `PPid`, at most [`MAX_ANCESTORS`] of them; PID 1 and a
/// parent outside this PID namespace (`PPid: 0`) end the walk unread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Chain {
    /// No `/proc` here (not Linux): nothing can be told.
    NoProc,
    /// Every process read has the flag clear.
    Clear,
    /// One of them has it: every decision from here is refused.
    Set,
    /// A status that cannot be read, has no `NoNewPrivs` line, or an
    /// ancestry too deep: andromedad refuses then too.
    Unknown,
}

/// How many ancestors are read, as #287 reads them.
const MAX_ANCESTORS: usize = 64;

/// [`Chain`] for this process.
pub(crate) fn chain() -> Chain {
    chain_in(std::path::Path::new("/proc"))
}

/// [`Chain`] read under `proc` (tests give a directory of their own).
pub(crate) fn chain_in(proc: &std::path::Path) -> Chain {
    if !proc.join("self").exists() {
        return Chain::NoProc;
    }
    let mut pid = "self".to_owned();
    for _ in 0..=MAX_ANCESTORS {
        let Ok(status) = std::fs::read_to_string(proc.join(&pid).join("status")) else {
            return Chain::Unknown;
        };
        match in_status(&status) {
            None => return Chain::Unknown,
            Some(true) => return Chain::Set,
            Some(false) => {}
        }
        let parent = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .and_then(|value| value.trim().parse::<u32>().ok());
        match parent {
            None => return Chain::Unknown,
            Some(0 | 1) => return Chain::Clear,
            Some(parent) => pid = parent.to_string(),
        }
    }
    Chain::Unknown
}

#[cfg(test)]
mod tests {
    use super::{Chain, chain_in, in_status};

    /// A `/proc` of `(pid, NoNewPrivs, PPid)`; `self` is the first.
    fn proc(entries: &[(&str, Option<u8>, u32)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (pid, flag, parent) in entries {
            let path = dir.path().join(pid);
            std::fs::create_dir_all(&path).unwrap();
            let flag = flag.map_or_else(String::new, |f| format!("NoNewPrivs:\t{f}\n"));
            std::fs::write(
                path.join("status"),
                format!("Name:\tx\n{flag}PPid:\t{parent}\n"),
            )
            .unwrap();
        }
        dir
    }

    #[test]
    fn the_whole_chain_is_read_as_andromedad_reads_it() {
        let clear = proc(&[("self", Some(0), 40), ("40", Some(0), 1)]);
        assert_eq!(chain_in(clear.path()), Chain::Clear);
        let parent = proc(&[("self", Some(0), 40), ("40", Some(1), 1)]);
        assert_eq!(
            chain_in(parent.path()),
            Chain::Set,
            "an ancestor with the flag"
        );
        let missing = proc(&[("self", Some(0), 40), ("40", None, 1)]);
        assert_eq!(
            chain_in(missing.path()),
            Chain::Unknown,
            "no NoNewPrivs line"
        );
        let gone = proc(&[("self", Some(0), 40)]);
        assert_eq!(
            chain_in(gone.path()),
            Chain::Unknown,
            "a parent that cannot be read"
        );
        let outside = proc(&[("self", Some(0), 0)]);
        assert_eq!(
            chain_in(outside.path()),
            Chain::Clear,
            "outside the namespace: unread"
        );
        let looping = proc(&[("self", Some(0), 40), ("40", Some(0), 40)]);
        assert_eq!(chain_in(looping.path()), Chain::Unknown, "too deep");
        let none = tempfile::tempdir().unwrap();
        assert_eq!(chain_in(none.path()), Chain::NoProc);
    }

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
