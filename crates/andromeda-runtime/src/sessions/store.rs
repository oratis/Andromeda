//! Session logs on disk (T03 §4.3): `kernel/sessions/open/<id>/` holds
//! `events.jsonl` (the authority) and `checkpoint.json` (a cache); a closed
//! session's directory moves to `closed/`. A log that fails its chain is
//! renamed `events.corrupt.jsonl` and moved to `closed/` as evidence.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use andromeda_core::audit::previous_line_hash;
use andromeda_core::{Paths, Principal, SessionId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::record::{SessionLine, SessionRec, valid_line};
use super::state::SessionState;
use crate::chain::{ChainError, ChainHead, ChainStart, ChainedLog, Recovery};
use crate::writer::{Append, LogId};

const EVENTS: &str = "events.jsonl";
const CORRUPT: &str = "events.corrupt.jsonl";
const CHECKPOINT: &str = "checkpoint.json";

#[derive(Debug, thiserror::Error)]
pub enum SessionStoreError {
    #[error("I/O error on {}: {source}", .path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error("session {id} log is inconsistent: {reason}")]
    Corrupt { id: SessionId, reason: String },
    #[error("session {0} not found")]
    NotFound(SessionId),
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

/// What startup knows about an open session without loading it (T03 §4.9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub id: SessionId,
    pub created_by: Principal,
    pub parent: Option<SessionId>,
    pub expires_at: DateTime<Utc>,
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

/// Startup recovery counts for `daemon.started.data.recovered`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub sessions_recovered: usize,
    pub sessions_corrupt: Vec<SessionId>,
    pub session_records_dropped: u64,
    pub torn_tails: usize,
    pub moved_to_closed: Vec<SessionId>,
}

/// The sessions directories (from [`Paths`]).
#[derive(Debug, Clone)]
pub struct SessionDirs {
    open: PathBuf,
    closed: PathBuf,
}

impl SessionDirs {
    #[must_use]
    pub fn new(paths: &Paths) -> Self {
        Self {
            open: paths.open_sessions(),
            closed: paths.closed_sessions(),
        }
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

    /// Load an open session: from its checkpoint when the checkpoint still
    /// describes a record of the log, otherwise by replaying the whole log.
    ///
    /// # Errors
    /// [`SessionStoreError::NotFound`], I/O errors, a broken chain, or
    /// records that cannot follow each other ([`SessionStoreError::Corrupt`]).
    pub fn load(&self, id: SessionId) -> Result<LoadedSession, SessionStoreError> {
        let dir = self.open_dir(id);
        let events = dir.join(EVENTS);
        if !events.exists() {
            return Err(SessionStoreError::NotFound(id));
        }
        let corrupt = |reason: String| SessionStoreError::Corrupt { id, reason };
        if let Some(cp) = read_checkpoint(&dir).filter(|cp| cp.session == id && cp.v == 1) {
            let head = ChainHead {
                seq: cp.through_seq,
                hash: cp.through_hash.clone(),
                offset: cp.through_offset,
            };
            if let Ok((log, recovery)) = ChainedLog::open_from(&events, &head, valid_line) {
                let mut state = cp.state;
                let lines = read_after(&events, head.offset)?;
                let replayed = count(lines.len());
                for line in lines {
                    state.apply(&line.rec, line.ts).map_err(corrupt)?;
                }
                return Ok(LoadedSession {
                    state,
                    log,
                    recovery,
                    from_checkpoint: true,
                    replayed,
                });
            }
        }
        let (log, recovery) = ChainedLog::open(&events, &ChainStart::genesis(), valid_line)?;
        let lines = read_after(&events, 0)?;
        let replayed = count(lines.len());
        let state = fold(&lines).map_err(corrupt)?;
        Ok(LoadedSession {
            state,
            log,
            recovery,
            from_checkpoint: false,
            replayed,
        })
    }

    /// Save the state as of `head` (temporary file, sync, rename, directory
    /// sync). The writer thread is not involved: a checkpoint is only a cache.
    ///
    /// # Errors
    /// I/O errors.
    pub fn write_checkpoint(
        &self,
        state: &SessionState,
        head: &ChainHead,
    ) -> Result<(), SessionStoreError> {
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
        let tmp = dir.join(".checkpoint.json.tmp");
        let _ = fs::remove_file(&tmp);
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp).map_err(io(&tmp))?;
        file.write_all(&bytes).map_err(io(&tmp))?;
        file.sync_all().map_err(io(&tmp))?;
        let path = dir.join(CHECKPOINT);
        fs::rename(&tmp, &path).map_err(io(&path))?;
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
        let dir = self.open_dir(id);
        let events = dir.join(EVENTS);
        if events.exists() {
            fs::rename(&events, dir.join(CORRUPT)).map_err(io(&events))?;
        }
        let _ = fs::remove_file(dir.join(CHECKPOINT));
        sync_dir(&dir)?;
        self.move_to_closed(id)
    }

    /// A closed session marked corrupt: its directory holds only the
    /// renamed log.
    #[must_use]
    pub fn is_corrupt(&self, id: SessionId) -> bool {
        let dir = self.closed_dir(id);
        dir.join(CORRUPT).exists() && !dir.join(EVENTS).exists()
    }

    /// Load a closed session for `GET` (never written to again).
    ///
    /// # Errors
    /// As [`SessionDirs::load`].
    pub fn load_closed(&self, id: SessionId) -> Result<SessionState, SessionStoreError> {
        let events = self.closed_dir(id).join(EVENTS);
        if !events.exists() {
            return Err(SessionStoreError::NotFound(id));
        }
        crate::chain::verify(&events, &ChainStart::genesis(), valid_line)?;
        fold(&read_after(&events, 0)?).map_err(|reason| SessionStoreError::Corrupt { id, reason })
    }

    /// Startup step 6 (T03 §4.9.1) for every open session: repair a torn
    /// tail, drop trailing records whose audit record is past `audit_tail`
    /// (the session line reached the disk, the audit line did not), move a
    /// session that has a `closed` record to `closed/`, and set aside a log
    /// that fails its chain. Returns the index of the sessions still open.
    ///
    /// # Errors
    /// The directories cannot be read; a single bad log is reported, not
    /// returned.
    pub fn recover(
        &self,
        audit_tail: u64,
    ) -> Result<(Vec<IndexEntry>, RecoveryReport), SessionStoreError> {
        let mut index = Vec::new();
        let mut report = RecoveryReport::default();
        let entries = match fs::read_dir(&self.open) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((index, report)),
            Err(source) => {
                return Err(SessionStoreError::Io {
                    path: self.open.clone(),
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
        for id in ids {
            match self.recover_one(id, audit_tail, &mut report) {
                Ok(Some(entry)) => index.push(entry),
                Ok(None) => {}
                Err(SessionStoreError::Io { path, source }) => {
                    return Err(SessionStoreError::Io { path, source });
                }
                Err(_) => {
                    self.mark_corrupt(id)?;
                    report.sessions_corrupt.push(id);
                }
            }
        }
        Ok((index, report))
    }

    fn recover_one(
        &self,
        id: SessionId,
        audit_tail: u64,
        report: &mut RecoveryReport,
    ) -> Result<Option<IndexEntry>, SessionStoreError> {
        let LoadedSession {
            mut log, recovery, ..
        } = self.load(id)?;
        if recovery != Recovery::Clean {
            report.torn_tails += 1;
        }
        let events = self.open_dir(id).join(EVENTS);
        let lines = read_lines(&events)?;
        // The first record whose audit record is not on disk, and every
        // record after it, goes.
        if let Some(cut) = lines
            .iter()
            .position(|(line, _)| line.rec.audit_seq() > audit_tail)
        {
            let keep = if cut == 0 {
                ChainStart::genesis().head()
            } else {
                lines[cut - 1].1.clone()
            };
            log.truncate_to(&keep)?;
            report.session_records_dropped += count(lines.len() - cut);
            let _ = fs::remove_file(self.open_dir(id).join(CHECKPOINT));
        }
        drop(log);
        let kept: Vec<SessionLine> = read_lines(&events)?.into_iter().map(|(l, _)| l).collect();
        if kept.is_empty() {
            // Not even `opened` reached the audit log: the session never
            // existed for anyone.
            fs::remove_dir_all(self.open_dir(id)).map_err(io(&self.open))?;
            sync_dir(&self.open)?;
            return Ok(None);
        }
        let state = fold(&kept).map_err(|reason| SessionStoreError::Corrupt { id, reason })?;
        report.sessions_recovered += 1;
        if state.closed.is_some() {
            self.move_to_closed(id)?;
            report.moved_to_closed.push(id);
            return Ok(None);
        }
        Ok(Some(IndexEntry {
            id,
            created_by: state.created_by,
            parent: state.parent,
            expires_at: state.envelope.expires_at,
        }))
    }
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn read_checkpoint(dir: &Path) -> Option<Checkpoint> {
    serde_json::from_slice(&fs::read(dir.join(CHECKPOINT)).ok()?).ok()
}

/// Every complete line with the head it ends at.
fn read_lines(path: &Path) -> Result<Vec<(SessionLine, ChainHead)>, SessionStoreError> {
    let bytes = fs::read(path).map_err(io(path))?;
    let mut out = Vec::new();
    let mut offset = 0_u64;
    for raw in bytes.split_inclusive(|b| *b == b'\n') {
        let Some(body) = raw.strip_suffix(b"\n") else {
            break;
        };
        offset += count(raw.len());
        let line: SessionLine =
            serde_json::from_slice(body).map_err(|e| SessionStoreError::Io {
                path: path.to_owned(),
                source: std::io::Error::other(e),
            })?;
        let head = ChainHead {
            seq: line.seq,
            hash: previous_line_hash(body),
            offset,
        };
        out.push((line, head));
    }
    Ok(out)
}

fn read_after(path: &Path, offset: u64) -> Result<Vec<SessionLine>, SessionStoreError> {
    Ok(read_lines(path)?
        .into_iter()
        .filter(|(_, head)| head.offset > offset)
        .map(|(line, _)| line)
        .collect())
}

/// Fold a whole log: `opened` first, then everything else.
fn fold(lines: &[SessionLine]) -> Result<SessionState, String> {
    let (first, rest) = lines.split_first().ok_or("the log is empty")?;
    let SessionRec::Opened(opened) = &first.rec else {
        return Err("the log does not start with `opened`".into());
    };
    let mut state = SessionState::opened(opened, first.ts)?;
    for line in rest {
        state.apply(&line.rec, line.ts)?;
    }
    Ok(state)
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
