//! Output handling (T06 §4.12.6–§4.12.7): UTF-8 chunk boundaries, the
//! response budget and spilling the rest to disk.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::api::{SpillPaths, base64};

/// A chunk ready for the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chunk {
    Text(String),
    Binary(String),
}

/// Splits a byte stream into chunks that are valid UTF-8 whenever the
/// bytes allow it: up to three bytes of an incomplete trailing character
/// wait for the next chunk.
#[derive(Debug, Default)]
pub struct Utf8Splitter {
    carry: Vec<u8>,
}

impl Utf8Splitter {
    /// Feed bytes; returns the chunk to send, if any.
    pub fn push(&mut self, bytes: &[u8]) -> Option<Chunk> {
        let mut data = std::mem::take(&mut self.carry);
        data.extend_from_slice(bytes);
        match std::str::from_utf8(&data) {
            Ok(text) => (!text.is_empty()).then(|| Chunk::Text(text.to_owned())),
            Err(err) if err.error_len().is_none() && data.len() - err.valid_up_to() <= 3 => {
                // An incomplete character at the end: keep it for later.
                self.carry = data.split_off(err.valid_up_to());
                let text = String::from_utf8(data).unwrap_or_default();
                (!text.is_empty()).then_some(Chunk::Text(text))
            }
            Err(_) => Some(Chunk::Binary(base64(&data))),
        }
    }

    /// Whatever is left at the end of the stream.
    pub fn finish(&mut self) -> Option<Chunk> {
        let data = std::mem::take(&mut self.carry);
        (!data.is_empty()).then(|| Chunk::Binary(base64(&data)))
    }
}

/// Which stream a chunk came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
    /// A terminal: stdout and stderr merged (T06-18).
    Pty,
}

impl Stream {
    /// A small index per stream, for per-stream state.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Stdout => 0,
            Self::Stderr => 1,
            Self::Pty => 2,
        }
    }
}

/// The open spill files: one per pipe, or the terminal's one.
#[derive(Debug)]
enum SpillFiles {
    Pipes { stdout: File, stderr: File },
    Terminal(File),
}

impl SpillFiles {
    fn for_stream(&mut self, stream: Stream) -> Option<&mut File> {
        match (self, stream) {
            (Self::Pipes { stdout, .. }, Stream::Stdout) => Some(stdout),
            (Self::Pipes { stderr, .. }, Stream::Stderr) => Some(stderr),
            (Self::Terminal(file), Stream::Pty) => Some(file),
            // A stream the execution does not have: nothing is written.
            _ => None,
        }
    }
}

/// What to do with a piece of output.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Routed {
    /// Bytes that still go into the response.
    pub stream: Vec<u8>,
    /// This chunk crossed the budget: emit `truncated` once.
    pub truncated_now: bool,
}

/// Counts output against `output_bytes` and writes the rest to the spill
/// files, up to `spill_max_bytes`.
#[derive(Debug)]
pub struct OutputBudget {
    limit: u64,
    spill_max: u64,
    dir: PathBuf,
    streamed: u64,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub pty_bytes: u64,
    pub spill_bytes: u64,
    pub spill_dropped_bytes: u64,
    files: Option<SpillFiles>,
    spill_failed: bool,
    truncated: bool,
    /// The group of the spill directory and files (`lisa`).
    group: Option<u32>,
    /// Output comes from a terminal: one spill file, `pty`.
    terminal: bool,
}

impl OutputBudget {
    #[must_use]
    pub fn new(limit: u64, spill_max: u64, dir: PathBuf) -> Self {
        Self {
            limit,
            spill_max,
            dir,
            streamed: 0,
            stdout_bytes: 0,
            stderr_bytes: 0,
            pty_bytes: 0,
            spill_bytes: 0,
            spill_dropped_bytes: 0,
            files: None,
            spill_failed: false,
            truncated: false,
            group: None,
            terminal: false,
        }
    }

    /// Output of an execution with a terminal: spilled to one file, `pty`,
    /// instead of `stdout` and `stderr`.
    #[must_use]
    pub const fn with_terminal(mut self, terminal: bool) -> Self {
        self.terminal = terminal;
        self
    }

    /// Give the spill directory and files this group, so the harness can
    /// read them (T06 §4.12.7). The owner must be a member of it.
    #[must_use]
    pub const fn with_group(mut self, group: Option<u32>) -> Self {
        self.group = group;
        self
    }

    /// Whether output went over the response budget.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    /// Output was lost before it got here: the output counts as truncated.
    /// `true` when it was not yet (emit `truncated`).
    #[must_use]
    pub const fn cut(&mut self) -> bool {
        !std::mem::replace(&mut self.truncated, true)
    }

    /// Stream nothing more: what comes from here on is over the budget.
    pub const fn close(&mut self) {
        self.limit = self.streamed;
    }

    /// Bytes sent in the response so far.
    #[must_use]
    pub const fn streamed(&self) -> u64 {
        self.streamed
    }

    /// The spill paths, once spilling started.
    #[must_use]
    pub fn spill_paths(&self) -> Option<SpillPaths> {
        self.files.as_ref().map(|files| match files {
            SpillFiles::Pipes { .. } => SpillPaths {
                stdout: Some(self.dir.join("stdout")),
                stderr: Some(self.dir.join("stderr")),
                pty: None,
            },
            SpillFiles::Terminal(_) => SpillPaths {
                stdout: None,
                stderr: None,
                pty: Some(self.dir.join("pty")),
            },
        })
    }

    fn open(&mut self) -> Option<&mut SpillFiles> {
        if self.files.is_none() && !self.spill_failed {
            match open_spill(&self.dir, self.group, self.terminal) {
                Ok(files) => self.files = Some(files),
                // A full disk stops spilling; the process is unaffected.
                Err(_) => self.spill_failed = true,
            }
        }
        self.files.as_mut()
    }

    /// Account for `bytes` of `stream` and return the part to stream.
    pub fn route(&mut self, stream: Stream, bytes: &[u8]) -> Routed {
        let len = bytes.len() as u64;
        match stream {
            Stream::Stdout => self.stdout_bytes += len,
            Stream::Stderr => self.stderr_bytes += len,
            Stream::Pty => self.pty_bytes += len,
        }
        let room = usize::try_from(self.limit.saturating_sub(self.streamed)).unwrap_or(usize::MAX);
        let (head, tail) = bytes.split_at(room.min(bytes.len()));
        self.streamed += head.len() as u64;
        let mut routed = Routed {
            stream: head.to_vec(),
            truncated_now: false,
        };
        if !tail.is_empty() {
            routed.truncated_now = !self.truncated;
            self.truncated = true;
            let allowed = usize::try_from(self.spill_max.saturating_sub(self.spill_bytes))
                .unwrap_or(usize::MAX);
            let (kept, dropped) = tail.split_at(allowed.min(tail.len()));
            let written = match self.open().and_then(|files| files.for_stream(stream)) {
                Some(file) => file.write_all(kept).map_or(0, |()| kept.len()),
                None => 0,
            };
            self.spill_bytes += written as u64;
            self.spill_dropped_bytes += (dropped.len() + kept.len() - written) as u64;
        }
        routed
    }
}

fn open_spill(dir: &Path, group: Option<u32>, terminal: bool) -> std::io::Result<SpillFiles> {
    let open = open_spill_dir(dir, group)?;
    if terminal {
        Ok(SpillFiles::Terminal(open("pty")?))
    } else {
        Ok(SpillFiles::Pipes {
            stdout: open("stdout")?,
            stderr: open("stderr")?,
        })
    }
}

/// Create the spill directory; returns how to create a file in it.
fn open_spill_dir(
    dir: &Path,
    group: Option<u32>,
) -> std::io::Result<impl Fn(&str) -> std::io::Result<File>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(dir)?;
        // The umask may have narrowed the mode.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750))?;
        if group.is_some() {
            std::os::unix::fs::chown(dir, None, group)?;
        }
        Ok(move |name: &str| -> std::io::Result<File> {
            let file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o640)
                .open(dir.join(name))?;
            file.set_permissions(std::fs::Permissions::from_mode(0o640))?;
            if group.is_some() {
                std::os::unix::fs::fchown(&file, None, group)?;
            }
            Ok(file)
        })
    }
    #[cfg(not(unix))]
    {
        let _ = group;
        std::fs::create_dir_all(dir)?;
        Ok(move |name: &str| File::create(dir.join(name)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_boundaries_wait_for_the_rest_of_a_character() {
        let mut s = Utf8Splitter::default();
        let text = "héllo → 世界";
        let bytes = text.as_bytes();
        let mut out = String::new();
        for piece in bytes.chunks(1) {
            if let Some(Chunk::Text(t)) = s.push(piece) {
                out.push_str(&t);
            }
        }
        assert_eq!(out, text);
        assert_eq!(s.finish(), None);
        let mut s = Utf8Splitter::default();
        assert_eq!(s.push(&[0xff, b'a']), Some(Chunk::Binary("/2E=".into())));
        assert_eq!(s.push(&[0xe4, 0xb8]), None);
        assert_eq!(s.finish(), Some(Chunk::Binary("5Lg=".into())));
    }

    #[test]
    fn output_over_the_budget_spills_up_to_its_own_limit() {
        let dir = std::env::temp_dir().join(format!("andromeda-spill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut budget = OutputBudget::new(10, 8, dir.clone());
        assert_eq!(
            budget.route(Stream::Stdout, b"12345"),
            Routed {
                stream: b"12345".to_vec(),
                truncated_now: false
            }
        );
        let r = budget.route(Stream::Stderr, b"abcdefgh");
        assert_eq!(
            (r.stream.as_slice(), r.truncated_now),
            (b"abcde".as_slice(), true)
        );
        let r = budget.route(Stream::Stdout, b"WXYZ");
        assert_eq!((r.stream.len(), r.truncated_now), (0, false));
        assert!(budget.truncated());
        assert_eq!((budget.spill_bytes, budget.spill_dropped_bytes), (7, 0));
        budget.route(Stream::Stdout, b"0123456789");
        assert_eq!((budget.spill_bytes, budget.spill_dropped_bytes), (8, 9));
        assert_eq!(
            (budget.stdout_bytes, budget.stderr_bytes, budget.streamed()),
            (19, 8, 10)
        );
        assert_eq!(std::fs::read(dir.join("stderr")).unwrap(), b"fgh");
        assert_eq!(std::fs::read(dir.join("stdout")).unwrap(), b"WXYZ0");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(dir.join("stdout"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o640
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// T06-18: a terminal's output is one stream, counted as `pty_bytes`
    /// and spilled to the one file `pty`.
    #[test]
    fn a_terminal_spills_to_one_file() {
        let dir = std::env::temp_dir().join(format!("andromeda-spill-pty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut budget = OutputBudget::new(4, 100, dir.clone()).with_terminal(true);
        assert_eq!(budget.spill_paths(), None);
        let r = budget.route(Stream::Pty, b"abcdef");
        assert_eq!(
            (r.stream.as_slice(), r.truncated_now),
            (b"abcd".as_slice(), true)
        );
        budget.route(Stream::Pty, b"gh");
        assert_eq!(
            budget.spill_paths(),
            Some(SpillPaths {
                stdout: None,
                stderr: None,
                pty: Some(dir.join("pty")),
            })
        );
        assert_eq!(std::fs::read(dir.join("pty")).unwrap(), b"efgh");
        assert!(!dir.join("stdout").exists() && !dir.join("stderr").exists());
        assert_eq!(
            (budget.pty_bytes, budget.stdout_bytes, budget.spill_bytes),
            (8, 0, 4)
        );
        // A pipe stream on a terminal has no file: counted as dropped.
        budget.route(Stream::Stdout, b"zz");
        assert_eq!(budget.spill_dropped_bytes, 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn base64_matches_the_rfc_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected);
        }
    }
}
