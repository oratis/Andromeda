//! Which read-only anchors a run's output shows were in the way (T06-18,
//! decision D4): `read_only_anchor` in the result.
//!
//! Under [`AnchorMode::ReadOnly`](crate::proto::AnchorMode) a maintainer
//! script that writes an anchor fails with `EROFS` ("Read-only file
//! system"), and one that renames onto it or removes it with `EBUSY`
//! ("Device or resource busy": the anchor is a mount point). dpkg, the shell
//! and the tools print the path on the same line. The worker feeds this
//! scanner what it forwards of each phase's output; every absolute path on
//! such a line that is an anchor or lies under one names that anchor.
//!
//! Best effort and only a hint: the run's output is the package's to write,
//! so a package can name an anchor it never touched or hide one it did. The
//! run's outcome and the integrity check do not depend on it. Messages are
//! matched in English: the channel runs apt with an empty environment, so
//! in the C locale.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// What marks a line as an anchor in the way: `EROFS` and `EBUSY` as
/// strerror prints them, and as Python's `OSError` does.
const MARKERS: [&str; 4] = [
    "Read-only file system",
    "Device or resource busy",
    "[Errno 30]",
    "[Errno 16]",
];
/// A longer line is cut here; a dpkg or shell error is far shorter.
pub const MAX_LINE: usize = 8 * 1024;

/// One run's scanner: one partial line per stream (0 standard output, 1
/// standard error) and the anchors seen so far.
#[derive(Debug)]
pub struct BlockedScan {
    anchors: Vec<PathBuf>,
    partial: [Vec<u8>; 2],
    hits: BTreeSet<PathBuf>,
}

impl BlockedScan {
    /// A scanner for these anchors (absolute files or directories; paths
    /// are compared by component, so a relative one matches nothing).
    #[must_use]
    pub fn new(anchors: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            anchors: anchors.into_iter().collect(),
            partial: [Vec::new(), Vec::new()],
            hits: BTreeSet::new(),
        }
    }

    /// Feed a chunk of stream 0 (standard output) or 1 (standard error).
    pub fn push(&mut self, stream: usize, bytes: &[u8]) {
        let Some(slot) = self.partial.get_mut(stream) else {
            return;
        };
        let mut lines = Vec::new();
        for &byte in bytes {
            if byte == b'\n' {
                lines.push(std::mem::take(slot));
            } else if slot.len() < MAX_LINE {
                slot.push(byte);
            }
        }
        for line in lines {
            self.line(&line);
        }
    }

    /// Scan what is left of each stream and give the anchors seen, sorted.
    #[must_use]
    pub fn finish(mut self) -> Vec<String> {
        for stream in 0..2 {
            let line = std::mem::take(&mut self.partial[stream]);
            self.line(&line);
        }
        self.hits
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    }

    fn line(&mut self, line: &[u8]) {
        let text = String::from_utf8_lossy(line);
        if !MARKERS.iter().any(|m| text.contains(m)) {
            return;
        }
        for path in paths(&text) {
            for anchor in &self.anchors {
                if path.starts_with(anchor) {
                    self.hits.insert(anchor.clone());
                }
            }
        }
    }
}

/// Every absolute path on a line, without `.` components; one with `..`
/// is left out rather than resolved. dpkg prints archive members as
/// `./etc/…`, which counts as `/etc/…`.
fn paths(line: &str) -> Vec<PathBuf> {
    line.split(|c: char| c.is_whitespace() || "'\"`‘’“”()[]{},;".contains(c))
        .filter_map(|token| {
            let token = token.trim_end_matches(':');
            // A sentence's full stop, but not `..`.
            let token = match token.strip_suffix('.') {
                Some(rest) if !rest.ends_with('.') => rest,
                _ => token,
            };
            let token = token
                .strip_prefix('.')
                .filter(|t| t.starts_with('/'))
                .unwrap_or(token);
            if !token.starts_with('/') {
                return None;
            }
            let mut path = PathBuf::from("/");
            for component in Path::new(token).components() {
                match component {
                    Component::Normal(part) => path.push(part),
                    Component::RootDir | Component::CurDir => {}
                    Component::ParentDir | Component::Prefix(_) => return None,
                }
            }
            Some(path)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(anchors: &[&str], chunks: &[(usize, &str)]) -> Vec<String> {
        let mut s = BlockedScan::new(anchors.iter().map(PathBuf::from));
        for (stream, chunk) in chunks {
            s.push(*stream, chunk.as_bytes());
        }
        s.finish()
    }

    const ANCHORS: [&str; 4] = [
        "/etc/apt",
        "/etc/sudoers",
        "/etc/pam.d",
        "/opt/andromeda/lib",
    ];

    #[test]
    fn what_dpkg_the_shell_and_python_print() {
        for (line, want) in [
            (
                "dpkg: error processing archive /var/cache/apt/archives/x.deb (--unpack):\n \
                 unable to create '/etc/sudoers.d/x.dpkg-new' (while processing './etc/sudoers.d/x'): \
                 Read-only file system\n",
                vec![],
            ),
            (
                "unable to create '/etc/apt/sources.list.d/x.list.dpkg-new' (while processing \
                 './etc/apt/sources.list.d/x.list'): Read-only file system\n",
                vec!["/etc/apt"],
            ),
            (
                "/var/lib/dpkg/info/x.postinst: line 3: /etc/pam.d/common-auth: Read-only file system\n",
                vec!["/etc/pam.d"],
            ),
            (
                "mv: cannot move '/etc/sudoers.tmp' to '/etc/sudoers': Device or resource busy\n",
                vec!["/etc/sudoers"],
            ),
            (
                "rmdir: failed to remove '/etc/apt': Device or resource busy\n",
                vec!["/etc/apt"],
            ),
            (
                "OSError: [Errno 30] Read-only file system: '/opt/andromeda/lib/x'\n",
                vec!["/opt/andromeda/lib"],
            ),
            (
                "PermissionError: [Errno 16] Device or resource busy: \"/etc/apt/trusted.gpg.d\"\n",
                vec!["/etc/apt"],
            ),
            // dpkg names archive members `./etc/…`.
            (
                "dpkg: error: cannot create directory './etc/pam.d/x': Read-only file system\n",
                vec!["/etc/pam.d"],
            ),
            // A sentence's full stop after a file anchor.
            (
                "cannot replace /etc/sudoers. Device or resource busy\n",
                vec!["/etc/sudoers"],
            ),
        ] {
            assert_eq!(scan(&ANCHORS, &[(1, line)]), want, "{line}");
        }
    }

    const NONE: [&str; 0] = [];

    #[test]
    fn only_paths_under_an_anchor_on_a_marked_line() {
        for (stream, line) in [
            // A sibling that shares a prefix is not under the anchor.
            (1, "cp: '/etc/apt-old/x': Read-only file system\n"),
            (1, "touch: '/etc/sudoers2': Read-only file system\n"),
            // No marker, no anchor; another error is not this one.
            (0, "Setting up x: writing /etc/apt/x.list\n"),
            (1, "cp: '/etc/apt/x': Permission denied\n"),
            // Not resolved: `..` is left out.
            (1, "'/etc/apt/../shadow': Read-only file system\n"),
            (1, "rmdir /etc/apt/..: Read-only file system\n"),
            // An unknown stream is ignored.
            (2, "'/etc/apt/x': Read-only file system\n"),
        ] {
            assert_eq!(scan(&ANCHORS, &[(stream, line)]), NONE, "{line}");
        }
        for line in [
            "cannot write /etc/apt/x.: Read-only file system.\n",
            "'/etc/./apt//x': Read-only file system\n",
        ] {
            assert_eq!(scan(&ANCHORS, &[(1, line)]), ["/etc/apt"], "{line}");
        }
        // A relative anchor matches nothing.
        assert_eq!(
            scan(
                &["etc/apt"],
                &[(1, "'/etc/apt/x': Read-only file system\n")]
            ),
            NONE
        );
    }

    #[test]
    fn lines_split_across_chunks_and_streams() {
        let got = scan(
            &ANCHORS,
            &[
                (1, "cp: cannot create '/etc/pa"),
                (0, "Unpacking x ...\nsomething on "),
                (1, "m.d/x': Read-on"),
                (0, "stdout without newline"),
                (1, "ly file system\nmv: '/etc/apt/x' "),
                (1, "Device or resource busy"),
            ],
        );
        assert_eq!(got, ["/etc/apt", "/etc/pam.d"]);
        // The streams do not run into each other.
        assert_eq!(
            scan(
                &ANCHORS,
                &[(0, "'/etc/apt/x' "), (1, "Read-only file system\n")]
            ),
            NONE
        );
    }

    #[test]
    fn a_long_line_is_cut_not_kept_whole() {
        let mut s = BlockedScan::new([PathBuf::from("/etc/apt")]);
        s.push(1, &vec![b'x'; 3 * MAX_LINE]);
        assert_eq!(s.partial[1].len(), MAX_LINE);
        s.push(1, b" '/etc/apt/x': Read-only file system\n");
        assert_eq!(s.partial[1].len(), 0);
        // The marker fell past the cut.
        assert_eq!(s.finish(), NONE);
        let mut s = BlockedScan::new([PathBuf::from("/etc/apt")]);
        s.push(1, "'/etc/apt/x': Read-only file system ".as_bytes());
        s.push(1, &vec![b'x'; 3 * MAX_LINE]);
        assert_eq!(s.finish(), ["/etc/apt"]);
    }
}
