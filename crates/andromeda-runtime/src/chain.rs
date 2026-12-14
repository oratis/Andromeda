//! `ChainedLog`: newline-terminated JSON records with a contiguous sequence
//! and a SHA-256 hash chain (T03 §4.3.1). Audit segments, session logs and
//! the usage ledger share it.
//!
//! Every line is one JSON object starting with `{`, with at least `"v": 1`,
//! `"seq"` and `"prev"`. `seq` increases by one per line; `prev` is the
//! SHA-256 (lower-case hex) of the previous line's raw bytes without its LF,
//! or the chain's start value for the first line (64 zeros for a new chain,
//! the last hash of the previous segment for a continued one).
//!
//! Opening a file walks the chain. A torn tail left by a crash (a partial
//! last line, or trailing bytes that are not JSON, such as zero-filled blocks
//! even with a record's end after them) is truncated away. Anything a crash
//! cannot produce is a broken chain and is reported, never repaired: a
//! complete JSON object that does not continue the chain, a line holding a
//! valid record followed by more bytes (a removed line feed), or any
//! JSON object after a bad line.
//!
//! `open` repairs, so its caller must hold the volume's `kernel/.lock` (only
//! the daemon or an offline tool with the daemon stopped). [`verify`] only reads.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use andromeda_core::audit::{GENESIS_HASH, previous_line_hash};
use serde::Deserialize;

/// Longest record accepted. Longer lines are never records.
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;

/// The owner's check of a whole record line (without its LF).
pub type Accept = fn(&[u8]) -> bool;

/// Accepts every line that has the link fields. Owners pass a stricter check.
#[must_use]
pub fn any_record(_: &[u8]) -> bool {
    true
}

/// Where a file's chain must begin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStart {
    pub first_seq: u64,
    pub prev: String,
}

impl ChainStart {
    /// A new chain: sequence 1 after 64 zeros.
    #[must_use]
    pub fn genesis() -> Self {
        Self {
            first_seq: 1,
            prev: GENESIS_HASH.to_owned(),
        }
    }

    /// The head before the first record: what a cut to the very start keeps.
    #[must_use]
    pub fn head(&self) -> ChainHead {
        ChainHead {
            seq: self.first_seq.saturating_sub(1),
            hash: self.prev.clone(),
            offset: 0,
        }
    }
}

/// The last committed record: its sequence (0 before the first), the hash a
/// next record must carry as `prev`, and the file length after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainHead {
    pub seq: u64,
    pub hash: String,
    pub offset: u64,
}

/// What a walk found at the end of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovery {
    Clean,
    /// Bytes after the last good record (removed by `open`, reported by `verify`).
    TornTail {
        from_offset: u64,
        dropped_bytes: u64,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    #[error("I/O error on {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{path}: chain broken at byte {offset} (expected seq {expected_seq}): {reason}")]
    Broken {
        path: PathBuf,
        offset: u64,
        expected_seq: u64,
        reason: String,
    },
    #[error("refusing to append to {path}: {reason}")]
    Rejected { path: PathBuf, reason: String },
    /// A previous I/O error left the file in an unknown state: drop this
    /// handle and open the file again.
    #[error("{path} failed earlier ({reason}); reopen it before writing")]
    Poisoned { path: PathBuf, reason: String },
    /// A saved head does not describe a record boundary of this file: walk
    /// the whole file instead.
    #[error("{path}: the saved head does not match the file: {reason}")]
    StaleHead { path: PathBuf, reason: String },
}

#[derive(Deserialize)]
struct Link {
    v: u64,
    seq: u64,
    prev: String,
}

/// How one line classifies.
enum Line {
    /// A version 1 record with the link fields.
    Record(Link),
    /// A complete JSON object (or a line beginning with one) that is not a
    /// usable record: a crash cannot write it.
    Foreign,
    /// Anything else: a partial line, zeros, non-JSON. A crash can leave it.
    Garbage,
}

fn classify(line: &[u8], complete: bool) -> Line {
    if !complete {
        return Line::Garbage;
    }
    // Every strict prefix of a record is invalid JSON, so a complete line that
    // starts with any JSON value was written whole: it is never a torn write.
    let mut stream = serde_json::Deserializer::from_slice(line).into_iter::<serde_json::Value>();
    let is_object = match stream.next() {
        Some(Ok(value)) => value.is_object(),
        _ => return Line::Garbage,
    };
    // A value followed by more bytes on the same line (a removed LF), an
    // array or any other non-object is foreign.
    if stream.byte_offset() != line.len() || !is_object || line.first() != Some(&b'{') {
        return Line::Foreign;
    }
    match serde_json::from_slice::<Link>(line) {
        Ok(fields) if fields.v == 1 => Line::Record(fields),
        _ => Line::Foreign,
    }
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

fn sync_parent(path: &Path) -> io::Result<()> {
    match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => File::open(dir)?.sync_all(),
        None => File::open(".")?.sync_all(),
    }
}

pub struct ChainedLog {
    path: PathBuf,
    file: File,
    head: ChainHead,
    durable: u64,
    accept: Accept,
    poisoned: Option<String>,
    #[cfg(feature = "fault-injection")]
    injected: Injected,
}

/// The test hooks' state (`fault-injection` only).
#[cfg(feature = "fault-injection")]
#[derive(Debug, Default)]
struct Injected {
    partial_write: bool,
    sync_failure: bool,
}

impl std::fmt::Debug for ChainedLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainedLog")
            .field("path", &self.path)
            .field("head", &self.head)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> ChainError + '_ {
    |source| ChainError::Io {
        path: path.to_owned(),
        source,
    }
}

impl ChainedLog {
    /// Create a new, empty file with mode 0600 and sync its directory entry.
    /// Fails if it exists.
    ///
    /// # Errors
    /// The file exists or cannot be created, or the directory cannot be synced.
    pub fn create(path: &Path, start: &ChainStart, accept: Accept) -> Result<Self, ChainError> {
        let file = private_options()
            .create_new(true)
            .open(path)
            .map_err(io_error(path))?;
        sync_parent(path).map_err(io_error(path))?;
        Ok(Self {
            path: path.to_owned(),
            file,
            head: start.head(),
            durable: 0,
            accept,
            poisoned: None,
            #[cfg(feature = "fault-injection")]
            injected: Injected::default(),
        })
    }

    /// Open an existing file, verify its whole chain and repair a torn tail.
    /// The caller must hold `kernel/.lock`.
    ///
    /// # Errors
    /// I/O errors, and [`ChainError::Broken`] for anything a crash cannot produce.
    pub fn open(
        path: &Path,
        start: &ChainStart,
        accept: Accept,
    ) -> Result<(Self, Recovery), ChainError> {
        Self::open_from(path, &start.head(), accept)
    }

    /// Like [`ChainedLog::open`], resuming at a saved head (for example the
    /// audit `head.json`). The bytes before `from.offset` are trusted once the
    /// record ending there is confirmed to be that head.
    ///
    /// # Errors
    /// As [`ChainedLog::open`]; [`ChainError::StaleHead`] when `from` is not a
    /// record boundary of this file with that seq and hash.
    pub fn open_from(
        path: &Path,
        from: &ChainHead,
        accept: Accept,
    ) -> Result<(Self, Recovery), ChainError> {
        let mut file = private_options().open(path).map_err(io_error(path))?;
        check_head(&mut file, path, from)?;
        let (head, recovery) = scan(&mut file, path, from, accept)?;
        if let Recovery::TornTail { from_offset, .. } = recovery {
            file.set_len(from_offset).map_err(io_error(path))?;
            file.sync_all().map_err(io_error(path))?;
        }
        let durable = head.offset;
        Ok((
            Self {
                path: path.to_owned(),
                file,
                head,
                durable,
                accept,
                poisoned: None,
                #[cfg(feature = "fault-injection")]
                injected: Injected::default(),
            },
            recovery,
        ))
    }

    /// Reopen at a head known to be on disk and discard everything after it.
    /// After a failed write or sync the bytes past the last successful sync
    /// cannot be trusted, even if reading them back succeeds (T03 §4.11).
    ///
    /// # Errors
    /// I/O errors; [`ChainError::StaleHead`] when `head` is not a record
    /// boundary of this file with that seq and hash.
    pub fn recover_to(path: &Path, head: &ChainHead, accept: Accept) -> Result<Self, ChainError> {
        let mut file = private_options().open(path).map_err(io_error(path))?;
        check_head(&mut file, path, head)?;
        file.set_len(head.offset).map_err(io_error(path))?;
        file.sync_all().map_err(io_error(path))?;
        Ok(Self {
            path: path.to_owned(),
            file,
            head: head.clone(),
            durable: head.offset,
            accept,
            poisoned: None,
            #[cfg(feature = "fault-injection")]
            injected: Injected::default(),
        })
    }

    /// Drop this handle and open the file again from its last committed record.
    ///
    /// # Errors
    /// As [`ChainedLog::open_from`].
    pub fn reopen(self) -> Result<(Self, Recovery), ChainError> {
        let (path, head, accept) = (self.path.clone(), self.head.clone(), self.accept);
        drop(self);
        Self::open_from(&path, &head, accept)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn head(&self) -> &ChainHead {
        &self.head
    }

    #[must_use]
    pub fn accept(&self) -> Accept {
        self.accept
    }

    /// Test hook (`fault-injection`): the next append writes half its
    /// bytes, then fails.
    #[cfg(feature = "fault-injection")]
    pub fn inject_partial_write(&mut self) {
        self.injected.partial_write = true;
    }

    /// Test hook (`fault-injection`): the next sync that has data to sync
    /// fails, as a failed `fdatasync` would, and poisons the handle.
    #[cfg(feature = "fault-injection")]
    pub fn inject_sync_failure(&mut self) {
        self.injected.sync_failure = true;
    }

    /// Whether an injected partial write is due (consumes it).
    #[cfg(feature = "fault-injection")]
    fn take_partial_write(&mut self) -> bool {
        std::mem::take(&mut self.injected.partial_write)
    }

    #[cfg(not(feature = "fault-injection"))]
    #[allow(clippy::unused_self)]
    const fn take_partial_write(&self) -> bool {
        false
    }

    /// Whether an injected sync failure is due (consumes it).
    #[cfg(feature = "fault-injection")]
    fn take_sync_failure(&mut self) -> bool {
        std::mem::take(&mut self.injected.sync_failure)
    }

    #[cfg(not(feature = "fault-injection"))]
    #[allow(clippy::unused_self)]
    const fn take_sync_failure(&self) -> bool {
        false
    }

    /// The I/O error that disabled this handle, if any.
    #[must_use]
    pub fn poisoned(&self) -> Option<&str> {
        self.poisoned.as_deref()
    }

    /// The sequence and `prev` the next record must carry.
    #[must_use]
    pub fn next(&self) -> (u64, &str) {
        (self.head.seq + 1, &self.head.hash)
    }

    /// Whether every appended record has been synced.
    #[must_use]
    pub fn is_durable(&self) -> bool {
        self.durable == self.head.offset
    }

    fn check_usable(&self) -> Result<(), ChainError> {
        match &self.poisoned {
            Some(reason) => Err(ChainError::Poisoned {
                path: self.path.clone(),
                reason: reason.clone(),
            }),
            None => Ok(()),
        }
    }

    fn poison(&mut self, source: io::Error) -> ChainError {
        self.poisoned = Some(source.to_string());
        ChainError::Io {
            path: self.path.clone(),
            source,
        }
    }

    /// Append one record (without its LF). The record must carry
    /// [`ChainedLog::next`] as its `seq` and `prev` and pass the owner's check.
    ///
    /// # Errors
    /// [`ChainError::Rejected`] for a malformed or out-of-chain line, without
    /// writing. An I/O error poisons the handle: the write is cut back if
    /// possible, and every later call fails until the file is reopened.
    pub fn append(&mut self, line: &[u8]) -> Result<ChainHead, ChainError> {
        self.check_usable()?;
        let reject = |reason: &str| ChainError::Rejected {
            path: self.path.clone(),
            reason: reason.to_owned(),
        };
        if line.contains(&b'\n') {
            return Err(reject("a record must fit on one line"));
        }
        if line.len() > MAX_RECORD_BYTES {
            return Err(reject("the record is too long"));
        }
        let Line::Record(fields) = classify(line, true) else {
            return Err(reject("not a version 1 record object with seq and prev"));
        };
        let (seq, prev) = self.next();
        if fields.seq != seq || fields.prev != prev {
            return Err(reject("the record does not continue the chain"));
        }
        if !(self.accept)(line) {
            return Err(reject("the record fails its owner's check"));
        }
        let mut bytes = Vec::with_capacity(line.len() + 1);
        bytes.extend_from_slice(line);
        bytes.push(b'\n');
        let written = if self.take_partial_write() {
            self.file
                .write_all(&bytes[..bytes.len() / 2])
                .and(Err(io::Error::other("injected partial write")))
        } else {
            self.file.write_all(&bytes)
        };
        if let Err(source) = written {
            // Remove the partial record if possible; the handle stays poisoned
            // either way because the file's true length is now uncertain.
            let _ = self.file.set_len(self.head.offset);
            return Err(self.poison(source));
        }
        self.head = ChainHead {
            seq,
            hash: previous_line_hash(line),
            offset: self.head.offset + bytes.len() as u64,
        };
        Ok(self.head.clone())
    }

    /// `fdatasync` everything appended so far.
    ///
    /// # Errors
    /// The sync fails; the handle is then poisoned (a retried sync may report
    /// success without the data being on disk).
    pub fn sync(&mut self) -> Result<(), ChainError> {
        self.check_usable()?;
        if !self.is_durable() {
            let synced = if self.take_sync_failure() {
                Err(io::Error::other("injected sync failure"))
            } else {
                self.file.sync_data()
            };
            if let Err(source) = synced {
                return Err(self.poison(source));
            }
            self.durable = self.head.offset;
        }
        Ok(())
    }

    /// Cut the file back to an earlier record of this log (a failed batch)
    /// and sync the cut.
    ///
    /// # Errors
    /// [`ChainError::StaleHead`] when `to` is not an earlier record boundary
    /// with that seq and hash; I/O errors poison the handle.
    pub fn truncate_to(&mut self, to: &ChainHead) -> Result<(), ChainError> {
        self.check_usable()?;
        if to.offset > self.head.offset || to.seq > self.head.seq {
            return Err(ChainError::StaleHead {
                path: self.path.clone(),
                reason: "cannot truncate forward".into(),
            });
        }
        check_head(&mut self.file, &self.path, to)?;
        if let Err(source) = self.file.set_len(to.offset) {
            return Err(self.poison(source));
        }
        if let Err(source) = self.file.sync_all() {
            return Err(self.poison(source));
        }
        self.head = to.clone();
        self.durable = to.offset;
        Ok(())
    }
}

/// Read-only verification: walks the chain like `open` but never changes
/// the file. Safe while the daemon writes, as far as reads see whole records.
///
/// # Errors
/// I/O errors and [`ChainError::Broken`].
pub fn verify(
    path: &Path,
    start: &ChainStart,
    accept: Accept,
) -> Result<(ChainHead, Recovery), ChainError> {
    let mut file = File::open(path).map_err(io_error(path))?;
    scan(&mut file, path, &start.head(), accept)
}

/// [`verify`] on a file already open (`path` names it in errors): a reader
/// that must check the same file it reads next uses one handle for both,
/// whatever a rename or an unlink does to the path meanwhile.
///
/// # Errors
/// As [`verify`].
pub fn verify_open(
    file: &mut File,
    path: &Path,
    start: &ChainStart,
    accept: Accept,
) -> Result<(ChainHead, Recovery), ChainError> {
    scan(file, path, &start.head(), accept)
}

/// Confirm that `head` ends a record of this file: the byte before its
/// offset is LF and that line has its seq and hash. Offset 0 is the start.
fn check_head(file: &mut File, path: &Path, head: &ChainHead) -> Result<(), ChainError> {
    let stale = |reason: &str| ChainError::StaleHead {
        path: path.to_owned(),
        reason: reason.to_owned(),
    };
    if head.offset == 0 {
        return Ok(());
    }
    let len = file.metadata().map_err(io_error(path))?.len();
    if head.offset > len {
        return Err(stale("its offset is past the end of the file"));
    }
    let window = u64::try_from(MAX_RECORD_BYTES + 1)
        .unwrap_or(u64::MAX)
        .min(head.offset);
    file.seek(SeekFrom::Start(head.offset - window))
        .map_err(io_error(path))?;
    let mut buf = vec![0; usize::try_from(window).unwrap_or(0)];
    file.read_exact(&mut buf).map_err(io_error(path))?;
    let Some(body) = buf.strip_suffix(b"\n") else {
        return Err(stale("its offset is not at the end of a line"));
    };
    let start = body.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    if start == 0 && window < head.offset {
        return Err(stale("the record ending there is too long"));
    }
    let line = &body[start..];
    match classify(line, true) {
        Line::Record(fields) if fields.seq == head.seq && previous_line_hash(line) == head.hash => {
            Ok(())
        }
        _ => Err(stale("the record ending there has another seq or hash")),
    }
}

/// Read one line of at most `MAX_RECORD_BYTES`; longer lines are consumed
/// to their LF (or the end) and reported as over-long.
fn read_line(reader: &mut impl BufRead, buf: &mut Vec<u8>) -> io::Result<(usize, bool, bool)> {
    buf.clear();
    let mut consumed = 0;
    let mut overlong = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok((consumed, false, overlong));
        }
        let (take, done) = match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if !overlong {
            let room = MAX_RECORD_BYTES + 1 - buf.len();
            if take > room {
                overlong = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        reader.consume(take);
        consumed += take;
        if done {
            return Ok((consumed, true, overlong));
        }
    }
}

fn scan(
    file: &mut File,
    path: &Path,
    from: &ChainHead,
    accept: Accept,
) -> Result<(ChainHead, Recovery), ChainError> {
    let len = file.metadata().map_err(io_error(path))?.len();
    file.seek(SeekFrom::Start(from.offset))
        .map_err(io_error(path))?;
    // Only the bytes there when the walk began: a record appended while it
    // runs (`verify` beside the writer) is not walked, and the head never
    // passes `len` (a partial line at that boundary is a torn tail).
    let mut reader = BufReader::new((&mut *file).take(len.saturating_sub(from.offset)));
    let mut head = from.clone();
    let mut offset = from.offset;
    let mut buf = Vec::new();
    let mut first_bad: Option<(u64, bool)> = None;
    loop {
        let (n, complete, overlong) = read_line(&mut reader, &mut buf).map_err(io_error(path))?;
        if n == 0 {
            break;
        }
        let line = buf.strip_suffix(b"\n").unwrap_or(&buf);
        let kind = if overlong {
            Line::Garbage
        } else {
            classify(line, complete)
        };
        match (&first_bad, kind) {
            (None, Line::Record(l))
                if l.seq == head.seq + 1 && l.prev == head.hash && accept(line) =>
            {
                head = ChainHead {
                    seq: l.seq,
                    hash: previous_line_hash(line),
                    offset: offset + n as u64,
                };
            }
            (None, Line::Garbage) => first_bad = Some((offset, false)),
            (None, Line::Record(_) | Line::Foreign) => first_bad = Some((offset, true)),
            // Any JSON object after a bad line: the bad line was not a torn tail.
            (Some((at, _)), Line::Record(_) | Line::Foreign) => first_bad = Some((*at, true)),
            (Some(_), Line::Garbage) => {}
        }
        offset += n as u64;
    }
    match first_bad {
        Some((at, true)) => Err(ChainError::Broken {
            path: path.to_owned(),
            offset: at,
            expected_seq: head.seq + 1,
            reason: "a record cannot continue the chain here, or follows an unreadable line".into(),
        }),
        _ if head.offset == len => Ok((head, Recovery::Clean)),
        _ => Ok((
            head.clone(),
            Recovery::TornTail {
                from_offset: head.offset,
                dropped_bytes: len - head.offset,
            },
        )),
    }
}
