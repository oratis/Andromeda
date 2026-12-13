//! Session logs on disk (T03 §4.3): `kernel/sessions/open/<id>/` holds
//! `events.jsonl` (the authority) and `checkpoint.json` (a cache); a closed
//! session's directory moves to `closed/`. A log that fails its chain is
//! renamed `events.corrupt.jsonl` and moved to `closed/` as evidence.
//!
//! Lines are read one at a time (the chain check and the fold each read
//! the file once), so no log is ever held in memory whole.
//!
//! `kernel/sessions/links/<sha256(client_ref)>.json` holds, for a Web
//! conversation whose session closed, the taint the next session under the
//! same `client_ref` inherits (T03 §4.8).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use andromeda_core::audit::previous_line_hash;
use andromeda_core::{CallId, Paths, Principal, SessionId, TaintState};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::record::{SessionLine, SessionRec, valid_line};
use super::state::{CallEntry, CallTrail, SessionState};
use crate::chain::{self, ChainError, ChainHead, ChainStart, ChainedLog, Recovery};
use crate::writer::{Append, LogId};

const EVENTS: &str = "events.jsonl";
const CORRUPT: &str = "events.corrupt.jsonl";
const CHECKPOINT: &str = "checkpoint.json";
const LINKS: &str = "links";

/// The link of a Web conversation's `client_ref` to the session that last
/// closed under it, for whatever reason (T03 §4.8). `taint` is everything
/// the conversation was tainted by so far; it only grows, and the next
/// session under the same reference starts with it. Written before that
/// session's `closed` record, so a close never frees the reference without
/// it.
///
/// `successor` names the session that holds the reference now. It is
/// written before that session's first record, so the link of a reference
/// whose session is not open and never closed cleanly (`successor` is set
/// and is not `predecessor`) shows a session lost with its taint (#208).
/// Before the first close under a reference the link is only that marker:
/// no `predecessor`, no `closed_at`, no taint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefLink {
    pub v: u32,
    pub client_ref: String,
    /// The session that closed last under this reference.
    pub predecessor: Option<SessionId>,
    pub closed_at: Option<DateTime<Utc>>,
    pub taint: TaintState,
    /// The session that holds the reference now (continues it), once
    /// there is one.
    pub successor: Option<SessionId>,
}

impl RefLink {
    /// The marker naming `holder` as the first session under `client_ref`.
    #[must_use]
    pub fn first(client_ref: &str, holder: SessionId) -> Self {
        Self {
            v: 1,
            client_ref: client_ref.to_owned(),
            predecessor: None,
            closed_at: None,
            taint: TaintState::default(),
            successor: Some(holder),
        }
    }

    /// A session named as the holder that neither is `predecessor` (it
    /// never closed cleanly) nor, the caller knows, is open: lost.
    #[must_use]
    pub fn lost_holder(&self) -> Option<SessionId> {
        self.successor.filter(|s| self.predecessor != Some(*s))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SessionStoreError {
    #[error("I/O error on {}: {source}", .path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// A transient chain failure (I/O, a poisoned handle): retry, never
    /// treat the session as corrupt.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// The log itself is bad: a broken chain, a line that does not parse,
    /// records that cannot follow each other.
    #[error("session {id} log is inconsistent: {reason}")]
    Corrupt { id: SessionId, reason: String },
    #[error("session {0} not found")]
    NotFound(SessionId),
    #[error("session {id}: the state is at seq {state} but the head at seq {head}")]
    StateNotAtHead {
        id: SessionId,
        state: u64,
        head: u64,
    },
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> SessionStoreError + '_ {
    |source| SessionStoreError::Io {
        path: path.to_owned(),
        source,
    }
}

fn sync_dir(dir: &Path) -> Result<(), SessionStoreError> {
    File::open(dir).and_then(|d| d.sync_all()).map_err(io(dir))
}

fn corrupt(id: SessionId, reason: impl Into<String>) -> SessionStoreError {
    SessionStoreError::Corrupt {
        id,
        reason: reason.into(),
    }
}

/// I/O failures stay errors; anything a log's bytes caused is corruption.
fn chain_fault(id: SessionId, e: ChainError) -> SessionStoreError {
    match e {
        ChainError::Io { .. } | ChainError::Poisoned { .. } => SessionStoreError::Chain(e),
        ChainError::Broken { .. } | ChainError::Rejected { .. } | ChainError::StaleHead { .. } => {
            corrupt(id, e.to_string())
        }
    }
}

/// The writer's name for a session's log.
#[must_use]
pub fn log_id(id: SessionId) -> LogId {
    LogId::new(format!("session/{id}"))
}

/// The writer step for one record, to put in the same transaction as its
/// audit record (T03 §4.9.2 ⑥).
#[must_use]
pub fn op(id: SessionId, rec: SessionRec, ts: DateTime<Utc>) -> Append {
    Append::new(log_id(id), move |ctx| {
        serde_json::to_vec(&SessionLine {
            v: 1,
            seq: ctx.seq,
            ts,
            prev: ctx.prev.to_owned(),
            rec,
        })
        .map_err(|e| e.to_string())
    })
}

/// The writer step for one record that follows its audit record in the
/// same transaction: the record carries that audit record's sequence.
#[must_use]
pub fn op_after_audit(id: SessionId, rec: SessionRec, ts: DateTime<Utc>) -> Append {
    Append::new(log_id(id), move |ctx| {
        let audit = ctx
            .earlier
            .iter()
            .rev()
            .find(|a| a.log.0 == crate::audit::AUDIT_LOG)
            .ok_or("no audit record precedes this session record")?;
        serde_json::to_vec(&SessionLine {
            v: 1,
            seq: ctx.seq,
            ts,
            prev: ctx.prev.to_owned(),
            rec: rec.with_audit_seq(audit.seq),
        })
        .map_err(|e| e.to_string())
    })
}

/// `checkpoint.json` (T03 §4.3.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    v: u8,
    session: SessionId,
    through_seq: u64,
    through_offset: u64,
    through_hash: String,
    state: SessionState,
}

impl Checkpoint {
    fn head(&self) -> ChainHead {
        ChainHead {
            seq: self.through_seq,
            hash: self.through_hash.clone(),
            offset: self.through_offset,
        }
    }

    /// Usable for `id`: this session, and a state at its own head.
    fn fits(&self, id: SessionId) -> bool {
        self.v == 1
            && self.session == id
            && self.state.id == id
            && self.state.seq == self.through_seq
    }
}

/// What startup knows about an open session without loading it (T03 §4.9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub id: SessionId,
    pub created_by: Principal,
    pub parent: Option<SessionId>,
    pub expires_at: DateTime<Utc>,
    /// `POST /v2/sessions` is idempotent by it while the session is open.
    pub client_ref: Option<String>,
    /// The time of its last record.
    pub active_at: DateTime<Utc>,
    /// Its call index from startup recovery's genesis pass (T03 §4.4.6),
    /// for its first load (or parked there when the session is evicted
    /// from memory); `None` when there is none.
    pub calls: Option<std::sync::Arc<super::callindex::CallIndex>>,
    /// The sidecar blocks startup recovery rewrote: a mismatched one is
    /// audited (`session.index_rebuilt`) when the session service starts.
    pub rewritten: super::callindex::Rewritten,
}

/// One directory in `closed/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosedEntry {
    pub id: SessionId,
    pub at: DateTime<Utc>,
    pub bytes: u64,
}

/// A session's state with its log, ready to hand to the writer.
#[derive(Debug)]
pub struct LoadedSession {
    pub state: SessionState,
    pub log: ChainedLog,
    pub recovery: Recovery,
    /// The checkpoint shortened the replay.
    pub from_checkpoint: bool,
    /// Records the log holds after the checkpoint (or in all).
    pub replayed: u64,
}

/// Startup recovery results for `daemon.started.data.recovered`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub sessions_recovered: usize,
    pub sessions_corrupt: Vec<SessionId>,
    pub session_records_dropped: u64,
    pub torn_tails: usize,
    /// Bytes cut from each log (a torn tail, records past the audit tail).
    pub trimmed: Vec<(SessionId, u64)>,
    pub moved_to_closed: Vec<SessionId>,
    /// Sessions that never existed for anyone, deleted: no log, an empty
    /// log, a torn `opened`, or an `opened` whose audit record is missing.
    pub ghosts: Vec<SessionId>,
    /// Closed sessions whose late records (appended through
    /// [`SessionDirs::reopen_closed`]) were cut, with the bytes cut.
    pub closed_trimmed: Vec<(SessionId, u64)>,
}

/// How reading a log's lines failed.
enum LineError {
    Io(std::io::Error),
    Bad(String),
}

impl LineError {
    fn into_store(self, id: SessionId, path: &Path) -> SessionStoreError {
        match self {
            Self::Io(source) => SessionStoreError::Io {
                path: path.to_owned(),
                source,
            },
            Self::Bad(reason) => corrupt(id, reason),
        }
    }
}

/// Call `f` for every complete line between byte offsets `from` and `end`
/// (record boundaries of a verified chain), with the head each line ends
/// at; `f` returns whether to go on. Each line is parsed once here (the
/// chain verification that precedes it reads the file separately).
fn each_line(
    path: &Path,
    from: u64,
    end: u64,
    mut f: impl FnMut(SessionLine, ChainHead) -> Result<bool, String>,
) -> Result<(), LineError> {
    let mut file = File::open(path).map_err(LineError::Io)?;
    file.seek(SeekFrom::Start(from)).map_err(LineError::Io)?;
    let mut reader = BufReader::new(file).take(end.saturating_sub(from));
    let mut offset = from;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).map_err(LineError::Io)?;
        let Some(body) = buf.strip_suffix(b"\n") else {
            return Ok(());
        };
        let at = offset;
        offset += count(n);
        let line: SessionLine = super::record::parse_line(body)
            .map_err(|e| LineError::Bad(format!("the line at byte {at}: {e}")))?;
        let head = ChainHead {
            seq: line.seq,
            hash: previous_line_hash(body),
            offset,
        };
        if !f(line, head).map_err(LineError::Bad)? {
            return Ok(());
        }
    }
}

/// The envelope in force, followed through a log from its first line: what
/// a whole-log lookup keeps of the session (T03 §4.12, #406 review: not the
/// whole state, whose envelope alone holds 256 grants). `opened` sets it
/// and must come first and once; each `resigned` replaces it.
#[derive(Default)]
struct Marks(Option<super::callindex::EnvMark>);

impl Marks {
    fn follow(&mut self, line: &SessionLine) -> Result<&super::callindex::EnvMark, String> {
        let of = |env: &andromeda_core::Envelope| super::callindex::EnvMark {
            id: env.id,
            generation: env.generation,
            posture_digest: env.posture_digest.clone(),
        };
        match &line.rec {
            SessionRec::Opened(_) if self.0.is_some() => {
                return Err("a second `opened` record".into());
            }
            SessionRec::Opened(o) => self.0 = Some(of(&o.envelope)),
            SessionRec::Resigned(r) if self.0.is_some() => self.0 = Some(of(&r.envelope)),
            _ => {}
        }
        self.0
            .as_ref()
            .ok_or_else(|| "the log does not start with `opened`".to_owned())
    }
}

/// Fold the next line into a state that starts at the log's first line.
fn step(state: &mut Option<SessionState>, line: &SessionLine) -> Result<(), String> {
    match state {
        None => *state = Some(SessionState::first(line)?),
        Some(s) => s.apply(line)?,
    }
    Ok(())
}

/// Fold a whole verified log, up to `end`.
fn fold_log(
    id: SessionId,
    path: &Path,
    end: u64,
) -> Result<(SessionState, u64), SessionStoreError> {
    let mut state = None;
    let mut lines = 0;
    each_line(path, 0, end, |line, _| {
        step(&mut state, &line)?;
        lines += 1;
        Ok(true)
    })
    .map_err(|e| e.into_store(id, path))?;
    Ok((state.ok_or_else(|| corrupt(id, "the log is empty"))?, lines))
}

/// The sessions directories (from [`Paths`]).
#[derive(Debug, Clone)]
pub struct SessionDirs {
    open: PathBuf,
    closed: PathBuf,
    links: PathBuf,
    call_block: u64,
}

impl SessionDirs {
    #[must_use]
    pub fn new(paths: &Paths) -> Self {
        Self {
            open: paths.open_sessions(),
            closed: paths.closed_sessions(),
            links: paths.sessions_dir().join(LINKS),
            call_block: super::callindex::CALL_BLOCK,
        }
    }

    /// Records per call-index block (tests use small ones).
    #[must_use]
    pub fn with_call_block(mut self, records: u64) -> Self {
        self.call_block = records.max(1);
        self
    }

    #[must_use]
    pub fn call_block(&self) -> u64 {
        self.call_block
    }

    #[must_use]
    pub fn open_dir(&self, id: SessionId) -> PathBuf {
        self.open.join(id.to_string())
    }

    #[must_use]
    pub fn closed_dir(&self, id: SessionId) -> PathBuf {
        self.closed.join(id.to_string())
    }

    /// A new session's empty log (0700 directory, 0600 file). The caller
    /// hands it to the writer and appends `opened` with its audit record.
    ///
    /// # Errors
    /// The directory or file exists or cannot be created.
    pub fn create(&self, id: SessionId) -> Result<ChainedLog, SessionStoreError> {
        let dir = self.open_dir(id);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir).map_err(io(&dir))?;
        sync_dir(&self.open)?;
        Ok(ChainedLog::create(
            &dir.join(EVENTS),
            &ChainStart::genesis(),
            valid_line,
        )?)
    }

    /// Load an open session whose log the writer does not hold (it may
    /// repair a torn tail). From its checkpoint when the checkpoint fits
    /// (this session, a state at its own head, a head that ends a record
    /// of the log) and every later line folds in; otherwise, or on any
    /// failure after the checkpoint, by replaying the whole log. The bytes
    /// before a checkpoint were verified from genesis by startup recovery.
    ///
    /// # Errors
    /// [`SessionStoreError::NotFound`], I/O errors, and
    /// [`SessionStoreError::Corrupt`] for a log that fails from genesis.
    pub fn load(&self, id: SessionId) -> Result<LoadedSession, SessionStoreError> {
        let dir = self.open_dir(id);
        let events = dir.join(EVENTS);
        if !exists(&events)? {
            return Err(SessionStoreError::NotFound(id));
        }
        if let Some(cp) = read_checkpoint(&dir).filter(|cp| cp.fits(id)) {
            match ChainedLog::open_from(&events, &cp.head(), valid_line) {
                Ok((log, recovery)) => {
                    let start = cp.through_offset;
                    let mut state = cp.state;
                    let mut replayed = 0;
                    let end = log.head().offset;
                    match each_line(&events, start, end, |line, _| {
                        state.apply(&line)?;
                        replayed += 1;
                        Ok(true)
                    }) {
                        Ok(()) => {
                            return Ok(LoadedSession {
                                state,
                                log,
                                recovery,
                                from_checkpoint: true,
                                replayed,
                            });
                        }
                        Err(LineError::Io(source)) => {
                            return Err(SessionStoreError::Io {
                                path: events,
                                source,
                            });
                        }
                        // The checkpoint does not fit what follows it.
                        Err(LineError::Bad(_)) => {}
                    }
                }
                Err(e @ (ChainError::Io { .. } | ChainError::Poisoned { .. })) => {
                    return Err(SessionStoreError::Chain(e));
                }
                // Stale, or broken after the head: the whole log decides.
                Err(_) => {}
            }
        }
        let (log, recovery) = ChainedLog::open(&events, &ChainStart::genesis(), valid_line)
            .map_err(|e| chain_fault(id, e))?;
        let (state, replayed) = fold_log(id, &events, log.head().offset)?;
        Ok(LoadedSession {
            state,
            log,
            recovery,
            from_checkpoint: false,
            replayed,
        })
    }

    /// Fold an open session's log without changing the file: the chain is
    /// verified from genesis and only whole verified records are read. Safe
    /// while the writer holds and appends to the log (the epoch reload of
    /// T03 §4.9.2). Returns the state and the head it is at.
    ///
    /// # Errors
    /// As [`SessionDirs::load`].
    pub fn read_open(&self, id: SessionId) -> Result<(SessionState, ChainHead), SessionStoreError> {
        read_verified(id, &self.open_dir(id).join(EVENTS))
    }

    /// Save the state as of `head`: a temporary file of its own, sync,
    /// rename, directory sync. The session service calls it under the
    /// session's lock with the writer's head for this log, so the state and
    /// the head describe the same record; a state at another seq is refused.
    ///
    /// # Errors
    /// [`SessionStoreError::StateNotAtHead`]; I/O errors.
    pub fn write_checkpoint(
        &self,
        state: &SessionState,
        head: &ChainHead,
    ) -> Result<(), SessionStoreError> {
        if state.seq != head.seq {
            return Err(SessionStoreError::StateNotAtHead {
                id: state.id,
                state: state.seq,
                head: head.seq,
            });
        }
        let dir = self.open_dir(state.id);
        let checkpoint = Checkpoint {
            v: 1,
            session: state.id,
            through_seq: head.seq,
            through_offset: head.offset,
            through_hash: head.hash.clone(),
            state: state.clone(),
        };
        let bytes = serde_json::to_vec(&checkpoint).map_err(|e| SessionStoreError::Io {
            path: dir.join(CHECKPOINT),
            source: std::io::Error::other(e),
        })?;
        let tmp = dir.join(format!(".checkpoint.{}.tmp", uuid::Uuid::new_v4()));
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let written = options.open(&tmp).and_then(|mut file| {
            file.write_all(&bytes)?;
            file.sync_all()
        });
        if let Err(source) = written {
            let _ = fs::remove_file(&tmp);
            return Err(SessionStoreError::Io { path: tmp, source });
        }
        crash_point!(C1);
        let path = dir.join(CHECKPOINT);
        fs::rename(&tmp, &path).map_err(io(&path))?;
        crash_point!(C2);
        sync_dir(&dir)
    }

    /// Move a closed session's directory to `closed/` (after the writer has
    /// released its log).
    ///
    /// # Errors
    /// I/O errors.
    pub fn move_to_closed(&self, id: SessionId) -> Result<(), SessionStoreError> {
        let from = self.open_dir(id);
        let to = self.closed_dir(id);
        fs::rename(&from, &to).map_err(io(&from))?;
        sync_dir(&self.open)?;
        sync_dir(&self.closed)
    }

    /// Keep a log that failed its chain or signature check as evidence:
    /// rename it `events.corrupt.jsonl`, drop the checkpoint, and move the
    /// directory to `closed/` (T03 §4.3.4).
    ///
    /// # Errors
    /// I/O errors.
    pub fn mark_corrupt(&self, id: SessionId) -> Result<(), SessionStoreError> {
        set_aside(&self.open_dir(id))?;
        self.move_to_closed(id)
    }

    /// Every directory in `closed/`, with when it closed (the checkpoint
    /// written at close; the directory's modification time without one)
    /// and its size, oldest first, for `maintain`'s retention (T03 §4.9.4).
    ///
    /// # Errors
    /// The directory cannot be listed.
    pub fn closed_inventory(&self) -> Result<Vec<ClosedEntry>, SessionStoreError> {
        let mut out = Vec::new();
        for id in session_ids(&self.closed)? {
            let dir = self.closed_dir(id);
            let at = read_checkpoint(&dir)
                .and_then(|cp| cp.state.closed.map(|c| c.at))
                .or_else(|| {
                    fs::metadata(&dir)
                        .and_then(|m| m.modified())
                        .ok()
                        .map(DateTime::<Utc>::from)
                })
                .unwrap_or_default();
            // The log, its checkpoint and the call index's sidecar files
            // (`calls/`, T03 §4.4.6): all of it is deleted with the session.
            let size = |dir: &Path| -> u64 {
                fs::read_dir(dir).map_or(0, |entries| {
                    entries
                        .filter_map(Result::ok)
                        .filter_map(|e| e.metadata().ok())
                        .filter(fs::Metadata::is_file)
                        .map(|m| m.len())
                        .sum()
                })
            };
            let bytes = size(&dir) + size(&dir.join(super::callindex::CALLS_DIR));
            out.push(ClosedEntry { id, at, bytes });
        }
        out.sort_by_key(|e| (e.at, e.id));
        Ok(out)
    }

    /// Delete a closed session's directory (retention). The caller holds
    /// the session's closed-log lock, so no late record is being appended.
    ///
    /// # Errors
    /// I/O errors.
    pub fn delete_closed(&self, id: SessionId) -> Result<(), SessionStoreError> {
        let dir = self.closed_dir(id);
        fs::remove_dir_all(&dir).map_err(io(&dir))?;
        sync_dir(&self.closed)
    }

    fn link_path(&self, client_ref: &str) -> PathBuf {
        use sha2::{Digest as _, Sha256};
        self.links.join(format!(
            "{}.json",
            andromeda_core::encoding::hex::encode(&Sha256::digest(client_ref))
        ))
    }

    /// The link of `client_ref`, if one was written (T03 §4.8).
    ///
    /// # Errors
    /// I/O errors, and a link that does not parse or names another
    /// reference (as `InvalidData`): the caller fails closed.
    pub fn read_link(&self, client_ref: &str) -> Result<Option<RefLink>, SessionStoreError> {
        let path = self.link_path(client_ref);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(&path)(e)),
        };
        let invalid = |reason: String| SessionStoreError::Io {
            path: path.clone(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, reason),
        };
        let link: RefLink = serde_json::from_slice(&bytes).map_err(|e| invalid(e.to_string()))?;
        if link.v != 1 || link.client_ref != client_ref {
            return Err(invalid("the link names another reference".into()));
        }
        Ok(Some(link))
    }

    /// Replace the link of `link.client_ref`: written to a temporary file,
    /// synced, renamed, and the directory synced.
    ///
    /// # Errors
    /// I/O errors.
    pub fn write_link(&self, link: &RefLink) -> Result<(), SessionStoreError> {
        if !exists(&self.links)? {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            match builder.create(&self.links) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io(&self.links)(e)),
            }
            if let Some(parent) = self.links.parent() {
                sync_dir(parent)?;
            }
        }
        let path = self.link_path(&link.client_ref);
        let bytes = serde_json::to_vec(link).map_err(|e| SessionStoreError::Io {
            path: path.clone(),
            source: std::io::Error::other(e),
        })?;
        let tmp = self
            .links
            .join(format!(".link.{}.tmp", uuid::Uuid::new_v4()));
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let written = options.open(&tmp).and_then(|mut file| {
            file.write_all(&bytes)?;
            file.sync_all()
        });
        if let Err(source) = written {
            let _ = fs::remove_file(&tmp);
            return Err(SessionStoreError::Io { path: tmp, source });
        }
        fs::rename(&tmp, &path).map_err(io(&path))?;
        sync_dir(&self.links)
    }

    /// A Web session whose taint can no longer be read (its log failed a
    /// check, or it is gone): an `unknown` source naming it is merged into
    /// its reference's link, so the next session there starts tainted,
    /// never clean. An unreadable link is replaced: the result is tainted
    /// anyway. The caller serializes link changes (the service's link lock;
    /// recovery runs alone).
    ///
    /// `holder`: the session was open, so it was the newest under its
    /// reference, and the next one continues from it. A closed session is
    /// older than (or is) the link's `predecessor`: the link keeps its
    /// `predecessor` and `successor`, and only its taint grows.
    ///
    /// # Errors
    /// The link cannot be written.
    pub fn link_unknown(
        &self,
        client_ref: &str,
        id: SessionId,
        holder: bool,
        at: DateTime<Utc>,
    ) -> Result<(), SessionStoreError> {
        let old = self.read_link(client_ref).ok().flatten();
        let mut taint = old.as_ref().map(|l| l.taint.clone()).unwrap_or_default();
        let source = andromeda_core::TaintSource {
            kind: andromeda_core::TaintKind::Unknown,
            reference: format!("andromeda:session/{id}: log unusable"),
            call: None,
            at,
        };
        taint
            .record(source)
            .map_err(|e| corrupt(id, e.to_string()))?;
        let link = match old {
            Some(old) if !holder => RefLink { taint, ..old },
            _ => RefLink {
                v: 1,
                client_ref: client_ref.to_owned(),
                predecessor: Some(id),
                closed_at: Some(at),
                taint,
                successor: None,
            },
        };
        self.write_link(&link)
    }

    /// Put back the link a creation replaced with its marker (`None`: there
    /// was none), when the creation failed before its first record.
    ///
    /// # Errors
    /// I/O errors.
    pub fn restore_link(
        &self,
        client_ref: &str,
        old: Option<&RefLink>,
    ) -> Result<(), SessionStoreError> {
        if let Some(old) = old {
            return self.write_link(old);
        }
        let path = self.link_path(client_ref);
        match fs::remove_file(&path) {
            Ok(()) => sync_dir(&self.links),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(&path)(e)),
        }
    }

    /// The `client_ref` of a Web session (no parent) from the first line of
    /// its log, which a chain that fails further on still has, or else from
    /// its checkpoint (a log lost, or its first line unreadable). A session
    /// with neither is caught by its link's holder marker instead.
    fn web_ref_in(id: SessionId, dir: &Path) -> Option<String> {
        let from_log = || {
            let file = File::open(dir.join(EVENTS)).ok()?;
            let mut first = String::new();
            BufReader::new(file.take(4 << 20))
                .read_line(&mut first)
                .ok()?;
            let line: SessionLine = super::record::parse_line(first.as_bytes()).ok()?;
            match line.rec {
                SessionRec::Opened(o) => Some((o.parent, o.client_ref)),
                _ => None,
            }
        };
        let from_checkpoint = || {
            let cp = read_checkpoint(dir).filter(|cp| cp.fits(id))?;
            Some((cp.state.parent, cp.state.client_ref))
        };
        match from_log().or_else(from_checkpoint)? {
            (None, r) => r,
            (Some(_), _) => None,
        }
    }

    /// The cold path (T03 §4.7.2): `call`'s entry as the session's state
    /// would hold it if its window kept every call, read from its own log
    /// (in `open/`, else in `closed/`) after verifying the chain from
    /// genesis, as every read does. `None` when the log has no `call`
    /// record for it. Read-only, so safe while the writer holds the log
    /// (the caller holds the session's lock, so nothing is appended).
    ///
    /// # Errors
    /// [`SessionStoreError::NotFound`] without a log, I/O errors, and
    /// [`SessionStoreError::Corrupt`] for a log that fails the check.
    ///
    /// `expected_seq` is the seq of the session's state (in memory, or
    /// read from `closed/` under the caller's lock): the log must end
    /// there. One that ends anywhere else, a valid prefix included, is
    /// [`SessionStoreError::Corrupt`]: cut between a call's record and its
    /// `executed`, it would still verify and let the call run again (#367
    /// review).
    pub fn find_call(
        &self,
        id: SessionId,
        call: CallId,
        expected_seq: u64,
    ) -> Result<Option<CallEntry>, SessionStoreError> {
        let (events, end) = self.verified_events(id, expected_seq)?;
        let mut marks = Marks::default();
        let mut trail = CallTrail::new(call);
        each_line(&events, 0, end, |line, _| {
            let mark = marks.follow(&line)?;
            trail.follow_under(mark.id, mark.generation, &mark.posture_digest, &line)?;
            Ok(true)
        })
        .map_err(|e| e.into_store(id, &events))?;
        Ok(trail.into_entry())
    }

    /// [`Self::find_call`] for an open session that also builds its call
    /// index from the same verified genesis pass (T03 §4.4.6): the full
    /// scan a lookup falls back to when the session has no index or a
    /// sidecar block did not hash to the held value. The log must end at
    /// `expected_seq`, the same head check. The caller compares the anchors
    /// with any it holds, then writes the ID lists.
    ///
    /// # Errors
    /// As [`Self::find_call`].
    pub fn find_call_building(
        &self,
        id: SessionId,
        call: CallId,
        expected_seq: u64,
    ) -> Result<(Option<CallEntry>, super::callindex::Builder), SessionStoreError> {
        let (events, end) = self.verified_events(id, expected_seq)?;
        let mut marks = Marks::default();
        let mut trail = CallTrail::new(call);
        let mut builder = super::callindex::Builder::new(self.call_block);
        each_line(&events, 0, end, |line, head| {
            let mark = marks.follow(&line)?;
            trail.follow_under(mark.id, mark.generation, &mark.posture_digest, &line)?;
            builder.visit(&line, &head);
            Ok(true)
        })
        .map_err(|e| e.into_store(id, &events))?;
        Ok((trail.into_entry(), builder))
    }

    /// `GET ?calls=n` past the window (T03 §4.7.2): what `GET` shows of the
    /// session's newest `n` calls, newest first, as its state would show
    /// them if its window kept `n`: read and checked as [`Self::find_call`]
    /// reads it, ending at `expected_seq` as it must. Only those `n` are
    /// kept while the log is read, and of each only what `GET` shows (T03
    /// §4.12, #406 review): not the session's state, nor whole call entries.
    ///
    /// # Errors
    /// As [`Self::find_call`].
    pub fn find_newest(
        &self,
        id: SessionId,
        n: usize,
        expected_seq: u64,
    ) -> Result<Vec<super::service::RecentCallView>, SessionStoreError> {
        use super::service::RecentCallView;
        let (events, end) = self.verified_events(id, expected_seq)?;
        let mut marks = Marks::default();
        // As a window keeping `n` holds them: a call decided again goes to
        // the back, as a new entry (its outcome, if any, comes after).
        let mut newest: std::collections::VecDeque<RecentCallView> =
            std::collections::VecDeque::new();
        each_line(&events, 0, end, |line, _| {
            marks.follow(&line)?;
            match &line.rec {
                SessionRec::Call(c) => {
                    if let Some(i) = newest.iter().position(|v| v.call == c.decision.call) {
                        newest.remove(i);
                    }
                    newest.push_back(RecentCallView {
                        call: c.decision.call,
                        at: line.ts,
                        tool: c.tool.clone(),
                        effect: c.decision.effect,
                        risk: c.decision.risk,
                        approval: c.decision.approval,
                        audit_seq: c.decision.audit_seq,
                        outcome: None,
                    });
                    if newest.len() > n {
                        newest.pop_front();
                    }
                }
                SessionRec::Outcome(o) => {
                    if let Some(view) = newest.iter_mut().find(|v| v.call == o.call) {
                        view.outcome = Some(o.status);
                    }
                }
                _ => {}
            }
            Ok(true)
        })
        .map_err(|e| e.into_store(id, &events))?;
        Ok(newest.into_iter().rev().collect())
    }

    /// The log of `id` (in `open/`, else in `closed/`) and the end of its
    /// chain, verified from genesis; [`SessionStoreError::Corrupt`] unless
    /// the chain ends at `expected_seq`, the seq of the session's state.
    /// With the filter of calls that left the window, "maybe, and the log
    /// says no" means a new call: true only of a log read to its real head
    /// (#367, #398 review).
    fn verified_events(
        &self,
        id: SessionId,
        expected_seq: u64,
    ) -> Result<(PathBuf, u64), SessionStoreError> {
        let open = self.open_dir(id).join(EVENTS);
        let events = if exists(&open)? {
            open
        } else {
            self.closed_dir(id).join(EVENTS)
        };
        if !exists(&events)? {
            return Err(SessionStoreError::NotFound(id));
        }
        let (head, _) = chain::verify(&events, &ChainStart::genesis(), valid_line)
            .map_err(|e| chain_fault(id, e))?;
        if head.seq != expected_seq {
            return Err(corrupt(
                id,
                format!(
                    "the log ends at seq {}, the session is at seq {expected_seq}",
                    head.seq
                ),
            ));
        }
        Ok((events, head.offset))
    }

    /// The `client_ref` of a closed Web session (none for a subagent),
    /// for its link when its log turns out to fail a check.
    #[must_use]
    pub fn closed_web_ref(&self, id: SessionId) -> Option<String> {
        Self::web_ref_in(id, &self.closed_dir(id))
    }

    /// Keep a closed session's log that failed a check as evidence, in
    /// place, as startup recovery does: renamed `events.corrupt.jsonl`,
    /// its checkpoint dropped (T03 §4.3.4). The session then reads as
    /// corrupt ([`SessionDirs::is_corrupt`]).
    ///
    /// # Errors
    /// I/O errors.
    pub fn set_aside_closed(&self, id: SessionId) -> Result<(), SessionStoreError> {
        set_aside(&self.closed_dir(id))
    }

    /// A closed session marked corrupt: its directory holds only the
    /// renamed log.
    #[must_use]
    pub fn is_corrupt(&self, id: SessionId) -> bool {
        let dir = self.closed_dir(id);
        dir.join(CORRUPT).exists() && !dir.join(EVENTS).exists()
    }

    /// Load a closed session for `GET` (verify-only, never repaired).
    ///
    /// # Errors
    /// As [`SessionDirs::load`].
    pub fn load_closed(&self, id: SessionId) -> Result<SessionState, SessionStoreError> {
        read_verified(id, &self.closed_dir(id).join(EVENTS)).map(|(state, _)| state)
    }

    /// A closed session's log, for the writer to append a late `tainted`
    /// or `outcome` record after the directory moved to `closed/` (T03
    /// §4.8); the caller releases it afterwards.
    ///
    /// # Errors
    /// As [`SessionDirs::load`].
    pub fn reopen_closed(&self, id: SessionId) -> Result<ChainedLog, SessionStoreError> {
        let events = self.closed_dir(id).join(EVENTS);
        if !exists(&events)? {
            return Err(SessionStoreError::NotFound(id));
        }
        ChainedLog::open(&events, &ChainStart::genesis(), valid_line)
            .map(|(log, _)| log)
            .map_err(|e| chain_fault(id, e))
    }

    /// Startup step 6 (T03 §4.9.1) for every open session: verify the
    /// whole log from genesis and repair a torn tail, drop trailing records
    /// whose audit record is past `audit_tail` (the session line reached
    /// the disk, the audit line did not), fold from genesis, move a session
    /// that has a `closed` record to `closed/`, set aside a corrupt log,
    /// delete a session that never existed, and leave a checkpoint at the
    /// verified head of each session still open. Returns their index.
    ///
    /// `audit_tail` is the head the audit log continues from: after a
    /// quarantine, the resumed head (`resume_seq - 1`), not the last good
    /// record before the break.
    ///
    /// # Errors
    /// I/O errors stop the start: a session that cannot be read now is not
    /// declared corrupt. A corrupt log is reported, not returned.
    pub fn recover(
        &self,
        audit_tail: u64,
    ) -> Result<(Vec<IndexEntry>, RecoveryReport), SessionStoreError> {
        let mut index = Vec::new();
        let mut report = RecoveryReport::default();
        // A link write that a crash cut short (the link itself is renamed
        // into place whole, or not at all).
        remove_stale_temporaries(&self.links)?;
        for id in session_ids(&self.open)? {
            match self.recover_one(id, audit_tail, &mut report) {
                Ok(Some(entry)) => index.push(entry),
                Ok(None) => {}
                Err(SessionStoreError::Corrupt { .. }) => {
                    // Before its reference is free (it never reaches the
                    // index): review blocker 2, #208.
                    if let Some(r) = Self::web_ref_in(id, &self.open_dir(id)) {
                        self.link_unknown(&r, id, true, chrono::Utc::now())?;
                    }
                    self.mark_corrupt(id)?;
                    report.sessions_corrupt.push(id);
                }
                Err(e) => return Err(e),
            }
        }
        // Sessions moved by this pass were checked above.
        let moved: BTreeSet<SessionId> = report.moved_to_closed.iter().copied().collect();
        for id in session_ids(&self.closed)? {
            if moved.contains(&id) {
                continue;
            }
            match self.recover_closed(id, audit_tail, &mut report) {
                Ok(()) => {}
                Err(SessionStoreError::Corrupt { .. }) => {
                    // Late taint after its close may be unreadable now.
                    if let Some(r) = Self::web_ref_in(id, &self.closed_dir(id)) {
                        self.link_unknown(&r, id, false, chrono::Utc::now())?;
                    }
                    set_aside(&self.closed_dir(id))?;
                    report.sessions_corrupt.push(id);
                }
                Err(e) => return Err(e),
            }
        }
        Ok((index, report))
    }

    /// A closed session's log takes late `tainted` and `outcome` records
    /// (T03 §4.8), so startup checks its tail as it checks open logs: the
    /// chain after the checkpoint written at close (from genesis without
    /// one), a torn tail repaired, and the first record whose audit record
    /// is past `audit_tail` cut with everything after it. The records after
    /// the checkpoint must fold onto the closed state; a log that fails is
    /// set aside as corrupt in place.
    fn recover_closed(
        &self,
        id: SessionId,
        audit_tail: u64,
        report: &mut RecoveryReport,
    ) -> Result<(), SessionStoreError> {
        let dir = self.closed_dir(id);
        let events = dir.join(EVENTS);
        remove_stale_temporaries(&dir)?;
        if !exists(&events)? {
            // Set aside earlier (the marker is there), or, as in `open/`, a
            // checkpoint whose log is gone: that log was lost.
            if !exists(&dir.join(CORRUPT))? && exists(&dir.join(CHECKPOINT))? {
                return Err(corrupt(id, "the log is missing but its checkpoint is not"));
            }
            return Ok(());
        }
        let opened = read_checkpoint(&dir)
            .filter(|cp| cp.fits(id))
            .and_then(|cp| {
                ChainedLog::open_from(&events, &cp.head(), valid_line)
                    .ok()
                    .map(|(log, recovery)| (log, recovery, Some(cp)))
            });
        let (mut log, recovery, cp) = if let Some(found) = opened {
            found
        } else {
            let (log, recovery) = ChainedLog::open(&events, &ChainStart::genesis(), valid_line)
                .map_err(|e| chain_fault(id, e))?;
            (log, recovery, None)
        };
        let mut trimmed = 0;
        if let Recovery::TornTail { dropped_bytes, .. } = recovery {
            report.torn_tails += 1;
            trimmed += dropped_bytes;
        }
        let end = log.head().clone();
        let (mut state, mut kept, start) = match cp {
            Some(cp) => {
                let head = cp.head();
                (Some(cp.state), head, cp.through_offset)
            }
            None => (None, ChainStart::genesis().head(), 0),
        };
        each_line(&events, start, end.offset, |line, head| {
            if line.rec.audit_seq() > audit_tail {
                return Ok(false);
            }
            step(&mut state, &line)?;
            kept = head;
            Ok(true)
        })
        .map_err(|e| e.into_store(id, &events))?;
        // Checked before anything is cut, so a log set aside keeps all of
        // its records as evidence.
        if state.is_none_or(|s| s.closed.is_none()) {
            drop(log);
            return Err(corrupt(id, "a log in closed/ without a `closed` record"));
        }
        if kept.seq < end.seq {
            log.truncate_to(&kept).map_err(|e| chain_fault(id, e))?;
            report.session_records_dropped += end.seq - kept.seq;
            trimmed += end.offset - kept.offset;
        }
        drop(log);
        if trimmed > 0 {
            report.closed_trimmed.push((id, trimmed));
        }
        Ok(())
    }

    fn recover_one(
        &self,
        id: SessionId,
        audit_tail: u64,
        report: &mut RecoveryReport,
    ) -> Result<Option<IndexEntry>, SessionStoreError> {
        let dir = self.open_dir(id);
        let events = dir.join(EVENTS);
        remove_stale_temporaries(&dir)?;
        super::callindex::remove_stale_temporaries(&dir).map_err(io(&dir))?;
        if !exists(&events)? {
            if exists(&dir.join(CORRUPT))? {
                // Set aside before a crash, not moved yet.
                return Err(corrupt(id, "the log was set aside as corrupt"));
            }
            if exists(&dir.join(CHECKPOINT))? {
                // A checkpoint is only written after records: the log is lost.
                return Err(corrupt(id, "the log is missing but its checkpoint is not"));
            }
            return self.forget(id, report);
        }
        let (mut log, recovery) = ChainedLog::open(&events, &ChainStart::genesis(), valid_line)
            .map_err(|e| chain_fault(id, e))?;
        let mut trimmed = 0;
        if let Recovery::TornTail { dropped_bytes, .. } = recovery {
            report.torn_tails += 1;
            trimmed += dropped_bytes;
        }
        let end = log.head().clone();
        let mut state = None;
        let mut kept = ChainStart::genesis().head();
        // The call index's anchors from this same pass over records the
        // open above verified from genesis (no second pass, T03 §4.4.6).
        let mut builder = super::callindex::Builder::new(self.call_block);
        each_line(&events, 0, end.offset, |line, head| {
            // The first record whose audit record is not on disk, and every
            // record after it, goes.
            if line.rec.audit_seq() > audit_tail {
                return Ok(false);
            }
            step(&mut state, &line)?;
            builder.visit(&line, &head);
            kept = head;
            Ok(true)
        })
        .map_err(|e| e.into_store(id, &events))?;
        if kept.seq < end.seq {
            log.truncate_to(&kept).map_err(|e| chain_fault(id, e))?;
            report.session_records_dropped += end.seq - kept.seq;
            trimmed += end.offset - kept.offset;
        }
        drop(log);
        if trimmed > 0 {
            report.trimmed.push((id, trimmed));
        }
        let Some(state) = state else {
            return self.forget(id, report);
        };
        report.sessions_recovered += 1;
        if state.closed.is_some() {
            // With a checkpoint, later starts check only its late records.
            self.write_checkpoint(&state, &kept)?;
            self.move_to_closed(id)?;
            report.moved_to_closed.push(id);
            return Ok(None);
        }
        // The first load then resumes here instead of replaying.
        let current = read_checkpoint(&dir)
            .is_some_and(|cp| cp.fits(id) && cp.head() == kept && cp.state == state);
        if !current {
            self.write_checkpoint(&state, &kept)?;
        }
        // Its ID lists are written (or rewritten) now; one that cannot be
        // leaves the session without an index, to be built by its first
        // lookup's full scan.
        let (calls, rewritten) = match builder.finish(Some(&dir)) {
            Ok((calls, rewritten)) => (calls.map(std::sync::Arc::new), rewritten),
            Err(e) => {
                tracing::warn!(session = %id, error = ?e, "the call index could not be written at start");
                (None, super::callindex::Rewritten::default())
            }
        };
        Ok(Some(IndexEntry {
            id,
            created_by: state.created_by,
            parent: state.parent,
            expires_at: state.envelope.expires_at,
            client_ref: state.client_ref.clone(),
            active_at: state.active_at,
            calls,
            rewritten,
        }))
    }

    /// Delete a session that never existed for anyone.
    fn forget(
        &self,
        id: SessionId,
        report: &mut RecoveryReport,
    ) -> Result<Option<IndexEntry>, SessionStoreError> {
        let dir = self.open_dir(id);
        fs::remove_dir_all(&dir).map_err(io(&dir))?;
        sync_dir(&self.open)?;
        report.ghosts.push(id);
        Ok(None)
    }
}

/// Keep a log that failed a check as evidence, in its directory: rename it
/// `events.corrupt.jsonl` (an empty one when the log itself is missing) and
/// drop the checkpoint.
fn set_aside(dir: &Path) -> Result<(), SessionStoreError> {
    let events = dir.join(EVENTS);
    let marker = dir.join(CORRUPT);
    if exists(&events)? {
        fs::rename(&events, &marker).map_err(io(&events))?;
    } else if !exists(&marker)? {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(&marker).map_err(io(&marker))?;
    }
    match fs::remove_file(dir.join(CHECKPOINT)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(io(&dir.join(CHECKPOINT))(e));
        }
        _ => {}
    }
    sync_dir(dir)
}

/// Verify a log from genesis without changing it, then fold its verified records.
fn read_verified(
    id: SessionId,
    events: &Path,
) -> Result<(SessionState, ChainHead), SessionStoreError> {
    if !exists(events)? {
        return Err(SessionStoreError::NotFound(id));
    }
    let (head, _) = chain::verify(events, &ChainStart::genesis(), valid_line)
        .map_err(|e| chain_fault(id, e))?;
    let (state, _) = fold_log(id, events, head.offset)?;
    Ok((state, head))
}

/// Temporary checkpoint files a crash left behind.
fn remove_stale_temporaries(dir: &Path) -> Result<(), SessionStoreError> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if (name.starts_with(".checkpoint.") || name.starts_with(".link."))
            && name.ends_with(".tmp")
        {
            let path = entry.path();
            fs::remove_file(&path).map_err(io(&path))?;
        }
    }
    Ok(())
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Whether `path` exists. Only "not found" is `false`: any other error is
/// an I/O error, so a log that cannot be inspected now is never taken for
/// a missing one.
fn exists(path: &Path) -> Result<bool, SessionStoreError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(SessionStoreError::Io {
            path: path.to_owned(),
            source,
        }),
    }
}

fn session_ids(dir: &Path) -> Result<Vec<SessionId>, SessionStoreError> {
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(source) => {
            return Err(SessionStoreError::Io {
                path: dir.to_owned(),
                source,
            });
        }
        Ok(entries) => entries,
    };
    let mut ids: Vec<SessionId> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok()))
        .collect();
    ids.sort();
    Ok(ids)
}

fn read_checkpoint(dir: &Path) -> Option<Checkpoint> {
    serde_json::from_slice(&fs::read(dir.join(CHECKPOINT)).ok()?).ok()
}

/// The sessions kept in memory, with their last use, and the choice of
/// which to evict (T03 §4.11: idle for 600 seconds, or the least recently
/// used beyond the limit). Eviction itself (checkpoint, release the log)
/// is the session service's.
#[derive(Debug)]
pub struct SessionCache<V> {
    entries: HashMap<SessionId, (V, Instant)>,
}

impl<V> Default for SessionCache<V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

impl<V: Clone> SessionCache<V> {
    /// The cached value, marking it used now.
    pub fn get(&mut self, id: SessionId, now: Instant) -> Option<V> {
        self.entries.get_mut(&id).map(|(v, at)| {
            *at = now;
            v.clone()
        })
    }

    pub fn insert(&mut self, id: SessionId, value: V, now: Instant) {
        self.entries.insert(id, (value, now));
    }

    pub fn remove(&mut self, id: SessionId) -> Option<V> {
        self.entries.remove(&id).map(|(v, _)| v)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Sessions to evict: every one idle for `idle`, then the least
    /// recently used until at most `max` remain.
    #[must_use]
    pub fn to_evict(&self, now: Instant, idle: Duration, max: usize) -> Vec<SessionId> {
        let mut by_age: Vec<(Instant, SessionId)> = self
            .entries
            .iter()
            .map(|(id, (_, at))| (*at, *id))
            .collect();
        by_age.sort();
        let mut evict: Vec<SessionId> = by_age
            .iter()
            .filter(|(at, _)| now.saturating_duration_since(*at) >= idle)
            .map(|(_, id)| *id)
            .collect();
        let mut remaining = self.entries.len() - evict.len();
        for (_, id) in &by_age {
            if remaining <= max {
                break;
            }
            if !evict.contains(id) {
                evict.push(*id);
                remaining -= 1;
            }
        }
        evict
    }
}

/// Group children by parent from an index (`SessionState.children`).
#[must_use]
pub fn children_of(index: &[IndexEntry]) -> BTreeMap<SessionId, Vec<SessionId>> {
    let mut map: BTreeMap<SessionId, Vec<SessionId>> = BTreeMap::new();
    for entry in index {
        if let Some(parent) = entry.parent {
            map.entry(parent).or_default().push(entry.id);
        }
    }
    map
}
