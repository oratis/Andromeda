//! `ChainedLog`: newline-terminated JSON records with a contiguous sequence
//! and a SHA-256 hash chain (T03 §4.3.1). Audit segments, session logs and
//! the usage ledger share it.
//!
//! Every line is one JSON object with at least `"v": 1`, `"seq"` and `"prev"`.
//! `seq` increases by one per line; `prev` is the SHA-256 (lower-case hex) of
//! the previous line's raw bytes without its LF, or the chain's start value
//! for the first line (64 zeros for a new chain, the last hash of the previous
//! segment for a continued one).
//!
//! Opening a file walks the chain. A torn tail left by a crash (a partial
//! last line, or trailing bytes that are not a record, such as zero-filled
//! blocks) is truncated away. A complete record that does not chain, or any
//! well-formed record after a bad one, is a broken chain and is reported,
//! never repaired: append-only writes cannot produce it, tampering can.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead as _, BufReader, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use andromeda_core::audit::{GENESIS_HASH, previous_line_hash};
use serde::Deserialize;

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
}

/// The last committed record: its sequence (0 before the first), the hash a
/// next record must carry as `prev`, and the file length after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainHead {
    pub seq: u64,
    pub hash: String,
    pub offset: u64,
}

/// What opening found at the end of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovery {
    Clean,
    /// Bytes after the last good record were removed (and the removal synced).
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
}

#[derive(Deserialize)]
struct Link {
    v: u64,
    seq: u64,
    prev: String,
}

fn link(line: &[u8]) -> Option<Link> {
    serde_json::from_slice::<Link>(line)
        .ok()
        .filter(|l| l.v == 1)
}

/// Accepts every line that has the link fields. Owners pass a stricter check.
#[must_use]
pub fn any_record(_: &[u8]) -> bool {
    true
}

pub struct ChainedLog {
    path: PathBuf,
    file: File,
    head: ChainHead,
    durable: u64,
}

impl std::fmt::Debug for ChainedLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainedLog")
            .field("path", &self.path)
            .field("head", &self.head)
            .finish_non_exhaustive()
    }
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

impl ChainedLog {
    fn io(path: &Path) -> impl FnOnce(io::Error) -> ChainError + '_ {
        |source| ChainError::Io {
            path: path.to_owned(),
            source,
        }
    }

    /// Create a new, empty file with mode 0600. Fails if it exists.
    ///
    /// # Errors
    /// The file exists or cannot be created.
    pub fn create(path: &Path, start: &ChainStart) -> Result<Self, ChainError> {
        let file = private_options()
            .create_new(true)
            .open(path)
            .map_err(Self::io(path))?;
        Ok(Self {
            path: path.to_owned(),
            file,
            head: ChainHead {
                seq: start.first_seq.saturating_sub(1),
                hash: start.prev.clone(),
                offset: 0,
            },
            durable: 0,
        })
    }

    /// Open an existing file, verify its whole chain and repair a torn tail.
    ///
    /// # Errors
    /// I/O errors, and [`ChainError::Broken`] for anything a crash cannot produce.
    pub fn open(
        path: &Path,
        start: &ChainStart,
        accept: &dyn Fn(&[u8]) -> bool,
    ) -> Result<(Self, Recovery), ChainError> {
        let from = ChainHead {
            seq: start.first_seq.saturating_sub(1),
            hash: start.prev.clone(),
            offset: 0,
        };
        Self::open_from(path, &from, accept)
    }

    /// Like [`ChainedLog::open`], resuming at a known good record (for example
    /// a saved head). The bytes before `from.offset` are trusted, not re-read.
    ///
    /// # Errors
    /// As [`ChainedLog::open`]; also when `from.offset` is past the end of the file.
    pub fn open_from(
        path: &Path,
        from: &ChainHead,
        accept: &dyn Fn(&[u8]) -> bool,
    ) -> Result<(Self, Recovery), ChainError> {
        let mut file = private_options().open(path).map_err(Self::io(path))?;
        let len = file.metadata().map_err(Self::io(path))?.len();
        if from.offset > len {
            return Err(ChainError::Broken {
                path: path.to_owned(),
                offset: from.offset,
                expected_seq: from.seq + 1,
                reason: format!("resume offset is past the end ({len} bytes)"),
            });
        }
        let walk = walk(&mut file, from, accept).map_err(Self::io(path))?;
        let recovery = match walk.first_bad {
            Some(bad) if bad.record || walk.later_record => {
                return Err(ChainError::Broken {
                    path: path.to_owned(),
                    offset: bad.offset,
                    expected_seq: walk.head.seq + 1,
                    reason: if bad.record {
                        "a complete record does not continue the chain".into()
                    } else {
                        "a well-formed record follows an unreadable one".into()
                    },
                });
            }
            _ if walk.head.offset == len => Recovery::Clean,
            _ => Recovery::TornTail {
                from_offset: walk.head.offset,
                dropped_bytes: len - walk.head.offset,
            },
        };
        if recovery != Recovery::Clean {
            file.set_len(walk.head.offset).map_err(Self::io(path))?;
            file.sync_all().map_err(Self::io(path))?;
        }
        let offset = walk.head.offset;
        Ok((
            Self {
                path: path.to_owned(),
                file,
                head: walk.head,
                durable: offset,
            },
            recovery,
        ))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn head(&self) -> &ChainHead {
        &self.head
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

    /// Append one record (without its LF). The record must carry
    /// [`ChainedLog::next`] as its `seq` and `prev`.
    ///
    /// # Errors
    /// [`ChainError::Rejected`] for a malformed or out-of-chain line; I/O
    /// errors, after which the file is cut back to the previous record.
    pub fn append(&mut self, line: &[u8]) -> Result<ChainHead, ChainError> {
        let reject = |reason: &str| ChainError::Rejected {
            path: self.path.clone(),
            reason: reason.to_owned(),
        };
        if line.contains(&b'\n') {
            return Err(reject("a record must fit on one line"));
        }
        let Some(l) = link(line) else {
            return Err(reject("not a version 1 record with seq and prev"));
        };
        let (seq, prev) = self.next();
        if l.seq != seq || l.prev != prev {
            return Err(reject("the record does not continue the chain"));
        }
        let mut bytes = Vec::with_capacity(line.len() + 1);
        bytes.extend_from_slice(line);
        bytes.push(b'\n');
        if let Err(source) = self.file.write_all(&bytes) {
            let _ = self.file.set_len(self.head.offset);
            return Err(ChainError::Io {
                path: self.path.clone(),
                source,
            });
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
    /// The sync fails.
    pub fn sync(&mut self) -> Result<(), ChainError> {
        if !self.is_durable() {
            self.file.sync_data().map_err(Self::io(&self.path))?;
            self.durable = self.head.offset;
        }
        Ok(())
    }

    /// Cut the file back to an earlier record of this log (after a failed
    /// batch), and sync the cut.
    ///
    /// # Errors
    /// I/O errors; `to` must not be past the current head.
    pub fn truncate_to(&mut self, to: &ChainHead) -> Result<(), ChainError> {
        if to.offset > self.head.offset {
            return Err(ChainError::Rejected {
                path: self.path.clone(),
                reason: "cannot truncate forward".into(),
            });
        }
        self.file.set_len(to.offset).map_err(Self::io(&self.path))?;
        self.file.sync_all().map_err(Self::io(&self.path))?;
        self.head = to.clone();
        self.durable = to.offset;
        Ok(())
    }
}

struct Bad {
    offset: u64,
    /// The bad line parses as a record: tampering, not a torn write.
    record: bool,
}

struct Walk {
    head: ChainHead,
    first_bad: Option<Bad>,
    /// A complete, well-formed record exists after the first bad line.
    later_record: bool,
}

fn walk(file: &mut File, from: &ChainHead, accept: &dyn Fn(&[u8]) -> bool) -> io::Result<Walk> {
    file.seek(SeekFrom::Start(from.offset))?;
    let mut reader = BufReader::new(&mut *file);
    let mut head = from.clone();
    let mut first_bad: Option<Bad> = None;
    let mut later_record = false;
    let mut offset = from.offset;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        let complete = buf.last() == Some(&b'\n');
        let line = buf.strip_suffix(b"\n").unwrap_or(&buf);
        // A complete line with the link fields is a record, even if it fails
        // the owner's check: only garbage or a partial line can be a torn write.
        let parsed = complete.then(|| link(line)).flatten();
        match (&first_bad, parsed) {
            (None, Some(l)) if l.seq == head.seq + 1 && l.prev == head.hash && accept(line) => {
                head = ChainHead {
                    seq: l.seq,
                    hash: previous_line_hash(line),
                    offset: offset + n as u64,
                };
            }
            (None, parsed) => {
                first_bad = Some(Bad {
                    offset,
                    record: parsed.is_some(),
                });
            }
            (Some(_), Some(_)) => later_record = true,
            (Some(_), None) => {}
        }
        offset += n as u64;
    }
    Ok(Walk {
        head,
        first_bad,
        later_record,
    })
}
