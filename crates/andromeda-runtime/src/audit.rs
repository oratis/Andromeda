//! The audit log (T03 §4.4): segments, rotation, startup verification and
//! quarantine, retention anchors, full verification, and queries.
//!
//! Segments are `kernel/audit/<first_seq:020>.jsonl`, one [`AuditRecord`]
//! per line, chained across segments. `head.json` speeds up the startup
//! check; `anchors.jsonl` records what retention removed, where a quarantine
//! resumed the chain, and when a full verification last passed.
//!
//! Every change that takes several steps writes its intent first, so a crash
//! is finished on the next start. Retention writes `audit.pruned`, then its
//! anchor, then deletes; [`open_audit`] deletes what the newest anchor
//! covers. Quarantine writes its anchor, then moves the segments, then
//! creates the segment the chain resumes in; [`open_audit`] completes both.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use andromeda_core::audit::{GENESIS_HASH, previous_line_hash};
use andromeda_core::{AuditRecord, CallId, ChangeId, GenerationId, Principal, SessionId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::chain::{self, ChainError, ChainHead, ChainStart, ChainedLog, Recovery};
use crate::writer::{Ack, Append, Durability, LogId, Txn, Writer, WriterError};

/// The writer's name for the active audit segment.
pub const AUDIT_LOG: &str = "audit";
/// `Paths::audit_anchors()`, relative to the audit directory.
pub const ANCHORS: &str = "anchors.jsonl";
/// `Paths::audit_quarantine()`, relative to the audit directory.
pub const QUARANTINE: &str = "quarantine";
const HEAD: &str = "head.json";

/// The 00 §7 event registry. Appending any other kind is refused.
pub const EVENT_KINDS: &[&str] = &[
    "daemon.started",
    "daemon.stopping",
    "posture.determined",
    "session.created",
    "session.closed",
    "session.tainted",
    "session.resigned",
    "session.index_rebuilt",
    "call.authorized",
    "call.outcome",
    "exec.started",
    "exec.finished",
    "exec.rejected",
    "approval.requested",
    "approval.decided",
    "approval.expired",
    "approval.cancelled",
    "approver.added",
    "approver.revoked",
    "change.proposed",
    "change.rejected",
    "change.applied",
    "change.withdrawn",
    "change.refused",
    "generation.activated",
    "generation.rolled_back",
    "generation.marked_good",
    "generation.pinned",
    "generation.pruned",
    "drift.adopted",
    "drift.reverted",
    "secret.set",
    "secret.deleted",
    "secret.loaded",
    "audit.exported",
    "audit.pruned",
    "safe_mode.entered",
    "safe_mode.cleared",
    "state.exported",
    "state.imported",
    "packages.replayed",
    "model.request",
    "token.revoke_failed",
    "budget.exceeded",
    "service.started",
    "service.exited",
    "service.restarted",
    "service.restart_requested",
    "stop_all",
    "resume",
    "rescue.invoked",
    "volume.migrated",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnBrokenChain {
    Refuse,
    Quarantine,
}

/// `[audit]` of the deployment configuration (T03 §5).
#[derive(Debug, Clone)]
pub struct AuditSettings {
    pub segment_max_bytes: u64,
    pub segment_max_age: Duration,
    pub head_every_records: u64,
    pub retain_days: u32,
    pub retain_max_bytes: u64,
    pub on_broken_chain: OnBrokenChain,
    pub query_scan_max_records: u64,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            segment_max_bytes: 64 * 1024 * 1024,
            segment_max_age: Duration::from_secs(24 * 3600),
            head_every_records: 10_000,
            retain_days: 90,
            retain_max_bytes: 1024 * 1024 * 1024,
            on_broken_chain: OnBrokenChain::Refuse,
            query_scan_max_records: 50_000,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("audit chain broken at seq {first_bad_seq} (segment {})", segment.display())]
    ChainBroken {
        first_bad_seq: u64,
        segment: PathBuf,
    },
    #[error(
        "the newest pruning anchor (through seq {through_seq}) has no matching audit.pruned record"
    )]
    AnchorUnconfirmed { through_seq: u64 },
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(transparent)]
    Writer(#[from] WriterError),
    #[error("audit event kind {0} is not registered (00 §7)")]
    UnknownKind(String),
    #[error("invalid audit record: {0}")]
    Invalid(String),
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> AuditError + '_ {
    |source| AuditError::Io {
        path: path.to_owned(),
        source,
    }
}

fn sync_dir(dir: &Path) -> Result<(), AuditError> {
    File::open(dir).and_then(|d| d.sync_all()).map_err(io(dir))
}

fn create_private_dir(path: &Path) -> Result<(), AuditError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path).map_err(io(path))
}

fn record_window() -> u64 {
    u64::try_from(chain::MAX_RECORD_BYTES + 1).unwrap_or(u64::MAX)
}

/// The record check every segment line must pass.
#[must_use]
pub fn valid_record(line: &[u8]) -> bool {
    serde_json::from_slice::<AuditRecord>(line).is_ok_and(|r| r.validate().is_ok())
}

#[must_use]
pub fn segment_name(first_seq: u64) -> String {
    format!("{first_seq:020}.jsonl")
}

fn segment_first(name: &str) -> Option<u64> {
    name.strip_suffix(".jsonl")
        .filter(|stem| stem.len() == 20 && stem.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|stem| stem.parse::<u64>().ok())
}

/// Segments sorted by their first sequence number.
///
/// # Errors
/// The directory cannot be read.
pub fn list_segments(dir: &Path) -> Result<Vec<(u64, PathBuf)>, AuditError> {
    let mut segments = Vec::new();
    for entry in fs::read_dir(dir).map_err(io(dir))? {
        let path = entry.map_err(io(dir))?.path();
        if let Some(first) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(segment_first)
        {
            segments.push((first, path));
        }
    }
    segments.sort();
    Ok(segments)
}

/// One line of `anchors.jsonl`. A pruning anchor keeps the untagged format
/// of T03 §4.4.2 and F06 §3.5; the others carry a `type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Anchor {
    Pruned(PrunedAnchor),
    Marker(Marker),
}

/// Retention removed every record up to and including `pruned_through_seq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrunedAnchor {
    pub pruned_through_seq: u64,
    pub last_hash: String,
    pub ts: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Marker {
    /// A broken chain was quarantined: the chain resumes at `resume_seq`
    /// (never reusing a number) after the record `after_seq`/`after_hash`.
    /// Written before `segments` move into `dir` (both relative to the
    /// audit directory).
    Quarantined {
        first_bad_seq: u64,
        after_seq: u64,
        after_hash: String,
        resume_seq: u64,
        dir: String,
        segments: Vec<String>,
        ts: DateTime<Utc>,
    },
    /// A full verification passed through `through_seq`; earlier
    /// quarantines no longer degrade the posture.
    Verified { through_seq: u64, ts: DateTime<Utc> },
}

/// Read `anchors.jsonl`. A partial last line (a crash during an append) is
/// ignored, and cut off when `repair` is set; any other bad line is an error.
pub(crate) fn read_anchors(dir: &Path, repair: bool) -> Result<Vec<Anchor>, AuditError> {
    let path = dir.join(ANCHORS);
    let bytes = match fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(AuditError::Io { path, source: e }),
        Ok(bytes) => bytes,
    };
    let mut anchors = Vec::new();
    let mut complete = 0;
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        let Some(body) = line.strip_suffix(b"\n") else {
            break;
        };
        complete += line.len();
        if body.is_empty() {
            continue;
        }
        let anchor = serde_json::from_slice(body).map_err(|e| {
            AuditError::Invalid(format!("{ANCHORS} line {}: {e}", anchors.len() + 1))
        })?;
        anchors.push(anchor);
    }
    if repair && complete < bytes.len() {
        let file = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(io(&path))?;
        file.set_len(u64::try_from(complete).unwrap_or(u64::MAX))
            .and_then(|()| file.sync_all())
            .map_err(io(&path))?;
    }
    Ok(anchors)
}

fn append_anchor(dir: &Path, anchor: &Anchor) -> Result<(), AuditError> {
    let path = dir.join(ANCHORS);
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&path).map_err(io(&path))?;
    let mut line = serde_json::to_vec(anchor).map_err(|e| AuditError::Invalid(e.to_string()))?;
    line.push(b'\n');
    file.write_all(&line).map_err(io(&path))?;
    file.sync_all().map_err(io(&path))?;
    sync_dir(dir)
}

pub(crate) fn latest_pruned(anchors: &[Anchor]) -> Option<(u64, String)> {
    anchors.iter().rev().find_map(|a| match a {
        Anchor::Pruned(p) => Some((p.pruned_through_seq, p.last_hash.clone())),
        Anchor::Marker(_) => None,
    })
}

/// A quarantine bridges the gap from `after` to `next_first`.
fn bridged(anchors: &[Anchor], after_seq: u64, after_hash: &str, next_first: u64) -> bool {
    anchors.iter().any(|a| {
        matches!(a, Anchor::Marker(Marker::Quarantined { after_seq: s, after_hash: h, resume_seq: r, .. })
            if *s == after_seq && h == after_hash && *r == next_first && *r > s.saturating_add(1))
    })
}

/// The newest quarantine not yet followed by a full verification.
fn unresolved(anchors: &[Anchor]) -> Option<&Marker> {
    for anchor in anchors.iter().rev() {
        match anchor {
            Anchor::Marker(Marker::Verified { .. }) => return None,
            Anchor::Marker(q @ Marker::Quarantined { .. }) => return Some(q),
            Anchor::Pruned(_) => {}
        }
    }
    None
}

/// `head.json`: the last settled record, only to shorten the startup walk.
/// It is saved only from synced records, so it never points past the files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadFile {
    pub seq: u64,
    pub hash: String,
    pub segment: u64,
    pub offset: u64,
}

fn write_head(dir: &Path, head: &HeadFile) -> Result<(), AuditError> {
    let tmp = dir.join(".head.json.tmp");
    let path = dir.join(HEAD);
    let _ = fs::remove_file(&tmp);
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp).map_err(io(&tmp))?;
    let text = serde_json::to_vec(head).map_err(|e| AuditError::Invalid(e.to_string()))?;
    file.write_all(&text).map_err(io(&tmp))?;
    file.sync_all().map_err(io(&tmp))?;
    fs::rename(&tmp, &path).map_err(io(&path))?;
    sync_dir(dir)
}

pub(crate) fn read_head(dir: &Path) -> Option<HeadFile> {
    serde_json::from_slice(&fs::read(dir.join(HEAD)).ok()?).ok()
}

pub(crate) fn remove_head(dir: &Path) -> Result<(), AuditError> {
    match fs::remove_file(dir.join(HEAD)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(AuditError::Io {
            path: dir.join(HEAD),
            source: e,
        }),
        _ => sync_dir(dir),
    }
}

/// The last complete record of a segment: (seq, hash, ts).
fn last_record(path: &Path) -> Result<Option<(u64, String, DateTime<Utc>)>, AuditError> {
    let mut file = File::open(path).map_err(io(path))?;
    let len = file.metadata().map_err(io(path))?.len();
    let window = len.min(record_window());
    file.seek(SeekFrom::Start(len - window)).map_err(io(path))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(io(path))?;
    let Some(body) = buf.strip_suffix(b"\n") else {
        return Ok(None);
    };
    let line = &body[body.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1)..];
    Ok(serde_json::from_slice::<AuditRecord>(line)
        .ok()
        .map(|r| (r.seq, previous_line_hash(line), r.ts)))
}

/// The first record of a segment: (seq, prev, ts). Reads at most one
/// record's worth; a first line that is not a record is `None`.
fn first_record(path: &Path) -> Result<Option<(u64, String, DateTime<Utc>)>, AuditError> {
    let file = File::open(path).map_err(io(path))?;
    let mut reader = BufReader::new(file.take(record_window()));
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line).map_err(io(path))?;
    let Some(body) = line.strip_suffix(b"\n") else {
        return Ok(None);
    };
    Ok(serde_json::from_slice::<AuditRecord>(body)
        .ok()
        .map(|r| (r.seq, r.prev, r.ts)))
}

/// The largest `seq` any line of a file claims.
fn max_seq_in(path: &Path) -> Result<u64, AuditError> {
    let bytes = fs::read(path).map_err(io(path))?;
    Ok(bytes
        .split(|b| *b == b'\n')
        .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
        .filter_map(|v| v.get("seq").and_then(serde_json::Value::as_u64))
        .max()
        .unwrap_or(0))
}

/// What startup verification found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainStatus {
    Intact,
    /// A quarantine not yet followed by a full verification: the posture
    /// keeps `audit_chain_broken` until [`verify_all`] passes and
    /// [`mark_verified`] records it (T03 §4.4.3).
    Quarantined {
        first_bad_seq: u64,
        last_good_seq: u64,
        /// Segment files moved, relative to the audit directory.
        moved: Vec<String>,
        /// The quarantine was decided by this start.
        this_start: bool,
    },
}

#[derive(Debug)]
pub struct OpenedAudit {
    pub log: ChainedLog,
    /// The active segment's first sequence number.
    pub active_first_seq: u64,
    /// When the active segment got its first record (for age rotation).
    pub active_opened_at: DateTime<Utc>,
    pub recovery: Recovery,
    pub status: ChainStatus,
    /// Whether `head.json` shortened the walk.
    pub resumed_from_head: bool,
    /// Segments an interrupted retention had anchored but not yet deleted.
    pub pruned_leftovers: usize,
}

fn status_of(anchors: &[Anchor], this_start: bool) -> ChainStatus {
    match unresolved(anchors) {
        Some(Marker::Quarantined {
            first_bad_seq,
            after_seq,
            dir,
            segments,
            ..
        }) => ChainStatus::Quarantined {
            first_bad_seq: *first_bad_seq,
            last_good_seq: *after_seq,
            moved: segments.iter().map(|s| format!("{dir}/{s}")).collect(),
            this_start,
        },
        _ => ChainStatus::Intact,
    }
}

fn opened_at(path: &Path, now: DateTime<Utc>) -> DateTime<Utc> {
    first_record(path)
        .ok()
        .flatten()
        .map_or(now, |(_, _, ts)| ts)
}

/// The stored line of `event` as record `seq` after `prev`, checked: what
/// the writer appends online, and the offline interface (§4.7.4) the same.
pub(crate) fn record_line(
    event: AuditEvent,
    seq: u64,
    prev: &str,
    ts: DateTime<Utc>,
) -> Result<Vec<u8>, String> {
    let record = AuditRecord {
        v: 1,
        seq,
        ts,
        prev: prev.to_owned(),
        kind: event.kind.to_owned(),
        principal: event.principal,
        session: event.session,
        call: event.call,
        change: event.change,
        generation: event.generation,
        summary: event.summary.chars().take(200).collect(),
        data: event.data,
    };
    record.validate().map_err(|e| e.to_string())?;
    serde_json::to_vec(&record).map_err(|e| e.to_string())
}

/// The highest sequence number known to have been used (quarantine
/// anchors, `head.json`), at least `start`: a quarantine never reuses one.
pub(crate) fn known_max(anchors: &[Anchor], head: Option<&HeadFile>, start: u64) -> u64 {
    anchors
        .iter()
        .filter_map(|a| match a {
            Anchor::Marker(Marker::Quarantined { resume_seq, .. }) => {
                Some(resume_seq.saturating_sub(1))
            }
            _ => None,
        })
        .chain(head.map(|h| h.seq))
        .fold(start, u64::max)
}

/// Startup step 6 (T03 §4.4.3): finish an interrupted quarantine or
/// retention, check segment continuity, walk the active segment (from
/// `head.json` when it is valid), repair a torn tail, and handle a broken
/// chain by policy.
///
/// # Errors
/// I/O errors, an unreadable `anchors.jsonl`, and
/// [`AuditError::ChainBroken`] under the `refuse` policy.
#[allow(clippy::too_many_lines)] // the §4.4.3 steps in order
pub fn open_audit(
    dir: &Path,
    settings: &AuditSettings,
    now: DateTime<Utc>,
) -> Result<OpenedAudit, AuditError> {
    let mut anchors = read_anchors(dir, true)?;
    if let Some(Anchor::Marker(q @ Marker::Quarantined { .. })) = anchors.last() {
        move_quarantined(dir, q)?;
    }
    let pruned = latest_pruned(&anchors);
    let pruned_leftovers = finish_prune(dir, pruned.as_ref())?;
    let segments = list_segments(dir)?;
    let head = read_head(dir);
    let start = pruned.unwrap_or_else(|| (0, GENESIS_HASH.to_owned()));
    // Numbers known to have been used, so a quarantine never reuses one.
    let known_max = known_max(&anchors, head.as_ref(), start.0);
    let refuse = settings.on_broken_chain == OnBrokenChain::Refuse;

    let Some((last_first, last_path)) = segments.last().cloned() else {
        // Nothing on disk: a new volume, or a quarantine that moved every
        // segment and stopped before creating the next one.
        if let Some(h) = head.as_ref().filter(|h| h.seq > start.0) {
            // head.json saw synced records that are gone.
            if refuse {
                return Err(AuditError::ChainBroken {
                    first_bad_seq: start.0 + 1,
                    segment: dir.join(segment_name(h.segment)),
                });
            }
            return quarantine(
                dir,
                &mut anchors,
                &[],
                0,
                start.0 + 1,
                &start,
                known_max,
                now,
            );
        }
        let first_seq = match anchors.last() {
            Some(Anchor::Marker(Marker::Quarantined {
                after_seq,
                after_hash,
                resume_seq,
                ..
            })) if *after_seq == start.0 && *after_hash == start.1 => *resume_seq,
            _ => start.0 + 1,
        };
        let chain_start = ChainStart {
            first_seq,
            prev: start.1.clone(),
        };
        return Ok(OpenedAudit {
            log: ChainedLog::create(
                &dir.join(segment_name(first_seq)),
                &chain_start,
                valid_record,
            )?,
            active_first_seq: first_seq,
            active_opened_at: now,
            recovery: Recovery::Clean,
            status: status_of(&anchors, false),
            resumed_from_head: false,
            pruned_leftovers,
        });
    };

    // Continuity of the segments, by their boundary records.
    let mut expected = start.clone();
    let mut break_at: Option<(usize, u64)> = None;
    for (i, (first, path)) in segments.iter().enumerate() {
        let continues = |seq: u64, expected: &(u64, String)| {
            seq == expected.0.saturating_add(1) || bridged(&anchors, expected.0, &expected.1, seq)
        };
        let start_ok = match first_record(path)? {
            Some((seq, prev, _)) => {
                seq == *first && prev == expected.1 && continues(seq, &expected)
            }
            // An empty active segment is fine; an empty sealed one is not.
            None => i + 1 == segments.len() && continues(*first, &expected),
        };
        if !start_ok {
            break_at = Some((i, expected.0.saturating_add(1)));
            break;
        }
        if i + 1 < segments.len() {
            let Some((seq, hash, _)) = last_record(path)? else {
                break_at = Some((i, *first));
                break;
            };
            expected = (seq, hash);
        }
    }

    let active_start = ChainStart {
        first_seq: last_first,
        prev: expected.1.clone(),
    };
    let opened = if break_at.is_none() {
        let from_head = head
            .as_ref()
            .filter(|h| h.segment == last_first)
            .and_then(|h| {
                let from = ChainHead {
                    seq: h.seq,
                    hash: h.hash.clone(),
                    offset: h.offset,
                };
                ChainedLog::open_from(&last_path, &from, valid_record).ok()
            });
        match from_head {
            Some((log, recovery)) => Ok((log, recovery, true)),
            None => ChainedLog::open(&last_path, &active_start, valid_record)
                .map(|(log, recovery)| (log, recovery, false)),
        }
    } else {
        Err(ChainError::Broken {
            path: segments[break_at.map_or(0, |b| b.0)].1.clone(),
            offset: 0,
            expected_seq: break_at.map_or(0, |b| b.1),
            reason: "segments do not continue each other".into(),
        })
    };
    match opened {
        Ok((log, recovery, resumed_from_head)) => {
            // head.json is saved from synced records only: a head in a later
            // segment, or past the tail, means records were removed.
            let lost = head.as_ref().is_some_and(|h| {
                h.segment > last_first || (h.segment == last_first && h.seq > log.head().seq)
            });
            if lost {
                if refuse {
                    return Err(AuditError::ChainBroken {
                        first_bad_seq: log.head().seq + 1,
                        segment: last_path,
                    });
                }
                let good = (log.head().seq, log.head().hash.clone());
                drop(log);
                return quarantine(
                    dir,
                    &mut anchors,
                    &segments,
                    segments.len(),
                    good.0 + 1,
                    &good,
                    known_max,
                    now,
                );
            }
            // A quarantine that stopped before creating its resume segment.
            if let Some(Anchor::Marker(Marker::Quarantined {
                after_seq,
                after_hash,
                resume_seq,
                ..
            })) = anchors.last()
                && log.head().seq == *after_seq
                && log.head().hash == *after_hash
                && last_first < *resume_seq
            {
                let chain_start = ChainStart {
                    first_seq: *resume_seq,
                    prev: after_hash.clone(),
                };
                let log = ChainedLog::create(
                    &dir.join(segment_name(*resume_seq)),
                    &chain_start,
                    valid_record,
                )?;
                return Ok(OpenedAudit {
                    log,
                    active_first_seq: *resume_seq,
                    active_opened_at: now,
                    recovery,
                    status: status_of(&anchors, false),
                    resumed_from_head: false,
                    pruned_leftovers,
                });
            }
            Ok(OpenedAudit {
                log,
                active_first_seq: last_first,
                active_opened_at: opened_at(&last_path, now),
                recovery,
                status: status_of(&anchors, false),
                resumed_from_head,
                pruned_leftovers,
            })
        }
        Err(ChainError::Broken {
            path, expected_seq, ..
        }) => {
            let mut index = segments
                .iter()
                .position(|(_, p)| *p == path)
                .unwrap_or(segments.len() - 1);
            // Two segments that do not continue each other: either side may be
            // the altered one, so the earlier one is not trusted either.
            if break_at.is_some() && index > 0 {
                index -= 1;
            }
            if refuse {
                return Err(AuditError::ChainBroken {
                    first_bad_seq: expected_seq,
                    segment: path,
                });
            }
            let good = expected_before(&segments, index, &start)?;
            quarantine(
                dir,
                &mut anchors,
                &segments,
                index,
                expected_seq,
                &good,
                known_max,
                now,
            )
        }
        Err(e) => Err(e.into()),
    }
}

/// Delete segments the newest pruning anchor covers (a retention that
/// stopped between its anchor and its deletions). Only when the last of them
/// ends at exactly the anchored record, and never the last segment;
/// otherwise the continuity check reports the mismatch.
fn finish_prune(dir: &Path, pruned: Option<&(u64, String)>) -> Result<usize, AuditError> {
    let Some((through, hash)) = pruned else {
        return Ok(0);
    };
    let segments = list_segments(dir)?;
    let covered: Vec<&PathBuf> = segments
        .iter()
        .filter(|(first, _)| first <= through)
        .map(|(_, path)| path)
        .collect();
    let Some(last) = covered.last() else {
        return Ok(0);
    };
    if covered.len() == segments.len()
        || !matches!(last_record(last)?, Some((seq, h, _)) if seq == *through && h == *hash)
    {
        return Ok(0);
    }
    for path in &covered {
        fs::remove_file(path).map_err(io(path))?;
        sync_dir(dir)?;
    }
    Ok(covered.len())
}

/// The last record before segment `index`: the end of the previous segment,
/// or the newest pruning anchor, or the genesis.
pub(crate) fn expected_before(
    segments: &[(u64, PathBuf)],
    index: usize,
    start: &(u64, String),
) -> Result<(u64, String), AuditError> {
    if index > 0
        && let Some((seq, hash, _)) = last_record(&segments[index - 1].1)?
    {
        return Ok((seq, hash));
    }
    Ok(start.clone())
}

/// A quarantine directory name from an anchor: `quarantine/<one component>`.
fn quarantine_dir(dir: &Path, rel: &str) -> Result<PathBuf, AuditError> {
    let name = rel
        .strip_prefix(QUARANTINE)
        .and_then(|r| r.strip_prefix('/'));
    let plain = name.is_some_and(|n| {
        let mut parts = Path::new(n).components();
        matches!(parts.next(), Some(Component::Normal(_))) && parts.next().is_none()
    });
    if plain {
        Ok(dir.join(rel))
    } else {
        Err(AuditError::Invalid(format!("quarantine directory {rel:?}")))
    }
}

/// Move the segments a quarantine anchor lists; idempotent.
fn move_quarantined(dir: &Path, marker: &Marker) -> Result<(), AuditError> {
    let Marker::Quarantined {
        dir: rel, segments, ..
    } = marker
    else {
        return Ok(());
    };
    let target = quarantine_dir(dir, rel)?;
    create_private_dir(&target)?;
    for name in segments {
        if segment_first(name).is_none() {
            return Err(AuditError::Invalid(format!("quarantined segment {name:?}")));
        }
        let from = dir.join(name);
        if !from.exists() {
            continue;
        }
        let to = target.join(name);
        if to.exists() {
            return Err(AuditError::Invalid(format!(
                "{} is already quarantined",
                to.display()
            )));
        }
        fs::rename(&from, &to).map_err(io(&from))?;
    }
    sync_dir(&target)?;
    sync_dir(&dir.join(QUARANTINE))?;
    sync_dir(dir)
}

/// Quarantine `segments[index..]`: the anchor first, then `head.json` goes,
/// then the moves, then the segment the chain resumes in.
#[allow(clippy::too_many_arguments)]
pub(crate) fn quarantine(
    dir: &Path,
    anchors: &mut Vec<Anchor>,
    segments: &[(u64, PathBuf)],
    index: usize,
    first_bad_seq: u64,
    good: &(u64, String),
    known_max: u64,
    now: DateTime<Utc>,
) -> Result<OpenedAudit, AuditError> {
    let mut max_seen = good.0.max(known_max);
    for (first, path) in &segments[index..] {
        // Past every quarantined name too: an empty segment's name is a
        // number no record used, but the resume segment must not take it.
        max_seen = max_seen.max(*first).max(max_seq_in(path)?);
    }
    let resume = max_seen
        .checked_add(1)
        .ok_or_else(|| AuditError::Invalid("audit sequence numbers are exhausted".into()))?;
    let marker = Marker::Quarantined {
        first_bad_seq,
        after_seq: good.0,
        after_hash: good.1.clone(),
        resume_seq: resume,
        dir: format!("{QUARANTINE}/{}", now.format("%Y%m%dT%H%M%S%.3fZ")),
        segments: segments[index..]
            .iter()
            .map(|(first, _)| segment_name(*first))
            .collect(),
        ts: now,
    };
    let anchor = Anchor::Marker(marker.clone());
    append_anchor(dir, &anchor)?;
    anchors.push(anchor);
    remove_head(dir)?;
    move_quarantined(dir, &marker)?;
    let start = ChainStart {
        first_seq: resume,
        prev: good.1.clone(),
    };
    let log = ChainedLog::create(&dir.join(segment_name(resume)), &start, valid_record)?;
    Ok(OpenedAudit {
        log,
        active_first_seq: resume,
        active_opened_at: now,
        recovery: Recovery::Clean,
        status: status_of(anchors, true),
        resumed_from_head: false,
        pruned_leftovers: 0,
    })
}

/// What a full verification walked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub first_seq: u64,
    pub last_seq: u64,
    pub last_hash: String,
    pub segments: usize,
    /// Quarantine gaps the chain was bridged across.
    pub bridges: usize,
}

/// Full verification (T03 §4.4.3, F06 §3.5): every record of every segment,
/// from the newest pruning anchor, across quarantine bridges. The newest
/// pruning anchor must be confirmed by an `audit.pruned` record in the
/// chain, so appending a forged anchor and deleting old segments is found.
/// Read-only and safe while the daemon writes (a torn tail is allowed only
/// in the active segment).
///
/// # Errors
/// [`AuditError::ChainBroken`], [`AuditError::AnchorUnconfirmed`], I/O errors.
pub fn verify_all(dir: &Path) -> Result<VerifyReport, AuditError> {
    let anchors = read_anchors(dir, false)?;
    let pruned = latest_pruned(&anchors);
    let mut expected = pruned
        .clone()
        .unwrap_or_else(|| (0, GENESIS_HASH.to_owned()));
    let mut report = VerifyReport {
        first_seq: expected.0 + 1,
        last_seq: expected.0,
        last_hash: expected.1.clone(),
        segments: 0,
        bridges: 0,
    };
    let mut confirmed = pruned.is_none();
    let segments = list_segments(dir)?;
    for (i, (first, path)) in segments.iter().enumerate() {
        let broken = |seq: u64| AuditError::ChainBroken {
            first_bad_seq: seq,
            segment: path.clone(),
        };
        if *first != expected.0.saturating_add(1) {
            if !bridged(&anchors, expected.0, &expected.1, *first) {
                return Err(broken(expected.0.saturating_add(1)));
            }
            report.bridges += 1;
        }
        let start = ChainStart {
            first_seq: *first,
            prev: expected.1.clone(),
        };
        let (head, recovery) = chain::verify(path, &start, valid_record).map_err(|e| match e {
            ChainError::Broken { expected_seq, .. } => broken(expected_seq),
            other => other.into(),
        })?;
        if recovery != Recovery::Clean && i + 1 < segments.len() {
            return Err(broken(head.seq + 1));
        }
        if !confirmed && let Some(p) = &pruned {
            confirmed = has_pruned_record(path, p)?;
        }
        expected = (head.seq, head.hash);
        report.segments += 1;
    }
    if !confirmed {
        return Err(AuditError::AnchorUnconfirmed {
            through_seq: pruned.map_or(0, |p| p.0),
        });
    }
    report.last_seq = expected.0;
    report.last_hash = expected.1;
    Ok(report)
}

fn has_pruned_record(path: &Path, (through, hash): &(u64, String)) -> Result<bool, AuditError> {
    let bytes = fs::read(path).map_err(io(path))?;
    Ok(bytes
        .split(|b| *b == b'\n')
        .filter(|line| line.windows(12).any(|w| w == b"audit.pruned"))
        .filter_map(|line| serde_json::from_slice::<AuditRecord>(line).ok())
        .any(|r| {
            r.kind == "audit.pruned"
                && r.data["through_seq"].as_u64() == Some(*through)
                && r.data["last_hash"].as_str() == Some(hash.as_str())
        }))
}

/// Record a passed full verification, ending the degraded status of earlier
/// quarantines.
///
/// # Errors
/// `anchors.jsonl` cannot be written.
pub fn mark_verified(
    dir: &Path,
    report: &VerifyReport,
    now: DateTime<Utc>,
) -> Result<(), AuditError> {
    append_anchor(
        dir,
        &Anchor::Marker(Marker::Verified {
            through_seq: report.last_seq,
            ts: now,
        }),
    )
}

/// One event before the writer assigns its sequence number and hash link.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub kind: &'static str,
    pub principal: Principal,
    pub session: Option<SessionId>,
    pub call: Option<CallId>,
    pub change: Option<ChangeId>,
    pub generation: Option<GenerationId>,
    pub summary: String,
    pub data: serde_json::Value,
}

impl AuditEvent {
    #[must_use]
    pub fn new(kind: &'static str, principal: Principal, summary: impl Into<String>) -> Self {
        Self {
            kind,
            principal,
            session: None,
            call: None,
            change: None,
            generation: None,
            summary: summary.into(),
            data: serde_json::json!({}),
        }
    }
}

struct Rotation {
    active_first_seq: u64,
    opened_at: DateTime<Utc>,
}

/// The segments a retention deletes ([`AuditLog::prune`]).
struct DueSegments {
    segments: Vec<PathBuf>,
    bytes: u64,
    /// The last record's sequence and hash.
    through: (u64, String),
}

/// The sealed segments (before `active`) older than `retain_days` or beyond
/// `retain_max_bytes`, oldest first, each verified to continue the chain.
fn due_segments(
    dir: &Path,
    settings: &AuditSettings,
    active: u64,
    now: DateTime<Utc>,
) -> Result<DueSegments, AuditError> {
    let anchors = read_anchors(dir, true)?;
    let mut expected = latest_pruned(&anchors).unwrap_or_else(|| (0, GENESIS_HASH.to_owned()));
    let segments = list_segments(dir)?;
    let mut total: u64 = segments
        .iter()
        .map(|(_, p)| fs::metadata(p).map_or(0, |m| m.len()))
        .sum();
    let cutoff = now - chrono::Duration::days(i64::from(settings.retain_days));
    let mut chosen = Vec::new();
    let mut bytes = 0_u64;
    for (first, path) in segments {
        if first >= active {
            break;
        }
        let Some((_, _, ts)) = last_record(&path)? else {
            break;
        };
        if ts >= cutoff && total <= settings.retain_max_bytes {
            break;
        }
        let broken = || AuditError::ChainBroken {
            first_bad_seq: expected.0.saturating_add(1),
            segment: path.clone(),
        };
        if first != expected.0.saturating_add(1)
            && !bridged(&anchors, expected.0, &expected.1, first)
        {
            return Err(broken());
        }
        let start = ChainStart {
            first_seq: first,
            prev: expected.1.clone(),
        };
        let Ok((head, Recovery::Clean)) = chain::verify(&path, &start, valid_record) else {
            return Err(broken());
        };
        let size = fs::metadata(&path).map_or(0, |m| m.len());
        total = total.saturating_sub(size);
        bytes += size;
        expected = (head.seq, head.hash);
        chosen.push(path);
    }
    Ok(DueSegments {
        segments: chosen,
        bytes,
        through: expected,
    })
}

/// What an append compares with the thresholds without the rotation lock
/// (T03-18): appends since `head.json` was last saved, and when the active
/// segment was opened (for age rotation), kept with [`Rotation`].
#[derive(Debug)]
struct Due {
    since_head: AtomicU64,
    opened_at_ms: AtomicI64,
}

/// Append handle for the audit log, cheap to clone.
#[derive(Clone)]
pub struct AuditLog {
    writer: Writer,
    dir: PathBuf,
    settings: AuditSettings,
    /// Held across rotation, retention and the start of a query, so they
    /// see one active segment.
    rotation: Arc<Mutex<Rotation>>,
    /// Read by every append; the lock is taken only when they cross a
    /// threshold.
    due: Arc<Due>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl AuditLog {
    /// Wrap a writer that owns the active segment under [`AUDIT_LOG`].
    /// `opened_at` is [`OpenedAudit::active_opened_at`], so age rotation
    /// does not restart with every daemon start.
    #[must_use]
    pub fn new(
        writer: Writer,
        dir: &Path,
        settings: AuditSettings,
        active_first_seq: u64,
        opened_at: DateTime<Utc>,
    ) -> Self {
        Self {
            writer,
            dir: dir.to_owned(),
            settings,
            rotation: Arc::new(Mutex::new(Rotation {
                active_first_seq,
                opened_at,
            })),
            due: Arc::new(Due {
                since_head: AtomicU64::new(0),
                opened_at_ms: AtomicI64::new(opened_at.timestamp_millis()),
            }),
        }
    }

    /// The writer step for one event, to combine with other records in one
    /// transaction (a session record after its `call.authorized`, T03 §4.11).
    ///
    /// # Errors
    /// The kind is not registered.
    pub fn op(event: AuditEvent, ts: DateTime<Utc>) -> Result<Append, AuditError> {
        if !EVENT_KINDS.contains(&event.kind) {
            return Err(AuditError::UnknownKind(event.kind.to_owned()));
        }
        Ok(Append::new(LogId::new(AUDIT_LOG), move |ctx| {
            record_line(event, ctx.seq, ctx.prev, ts)
        }))
    }

    /// Append one event and return its sequence number. Rotation and head
    /// saving run afterwards; their failure is logged, not returned, because
    /// the record is already written.
    ///
    /// # Errors
    /// Unknown kinds and writer failures.
    pub async fn append(
        &self,
        event: AuditEvent,
        durability: Durability,
        now: DateTime<Utc>,
    ) -> Result<u64, AuditError> {
        let ack = self
            .writer
            .write(Txn {
                appends: vec![Self::op(event, now)?],
                durability,
            })
            .await?;
        if let Err(e) = self.after_ack(&ack, now).await {
            tracing::warn!(error = %e, "audit rotation or head.json update failed after an append");
        }
        Ok(ack.assigned[0].seq)
    }

    /// [`AuditLog::after_append`] for a transaction the writer acknowledged
    /// with `ack`: where the audit log ends after it is in `ack`, so an
    /// append that crosses no threshold (`segment_max_bytes`,
    /// `segment_max_age`, `head_every_records`) takes no lock and does not
    /// ask the writer (T03-18). Concurrent appends then reach the writer
    /// together and share its `fdatasync`. Call after appends made through
    /// [`AuditLog::op`].
    ///
    /// # Errors
    /// Writer failures or I/O errors.
    pub async fn after_ack(&self, ack: &Ack, now: DateTime<Utc>) -> Result<(), AuditError> {
        let audit = LogId::new(AUDIT_LOG);
        let offset = ack
            .assigned
            .iter()
            .filter(|a| a.log == audit)
            .map(|a| a.offset)
            .max();
        self.check(offset, now).await
    }

    /// Rotate when the active segment is too large or too old, and save the
    /// head every `head_every_records`, after an append made through
    /// [`AuditLog::op`] whose acknowledgement is not at hand: the full
    /// check, under the rotation lock with the writer's heads
    /// ([`AuditLog::after_ack`] is the one appends use).
    ///
    /// # Errors
    /// Writer failures or I/O errors.
    pub async fn after_append(&self, now: DateTime<Utc>) -> Result<(), AuditError> {
        self.check(None, now).await
    }

    /// Count the append toward `head.json`; with `offset` (where the audit
    /// log ends after it), return at once when no threshold is crossed.
    /// Otherwise the full check under the rotation lock, as before T03-18:
    /// the heads read again there, so appends that cross together rotate
    /// once and save the head once. The append is acknowledged (and synced,
    /// if it asked) before this runs; rotation and `head.json` are not part
    /// of the acknowledgement, and a start recovers both (T03 §4.4).
    async fn check(&self, offset: Option<u64>, now: DateTime<Utc>) -> Result<(), AuditError> {
        let every = self.settings.head_every_records;
        let count = self.due.since_head.fetch_add(1, Ordering::AcqRel) + 1;
        if let Some(offset) = offset {
            // An open time that cannot be represented is not "age 0": the
            // full check decides (#449 review).
            let age = DateTime::from_timestamp_millis(
                self.due.opened_at_ms.load(Ordering::Acquire),
            )
            .map(|opened| {
                now.signed_duration_since(opened)
                    .to_std()
                    .unwrap_or_default()
            });
            let crossed = count >= every
                || offset >= self.settings.segment_max_bytes
                || age.is_none_or(|age| age >= self.settings.segment_max_age);
            if !crossed {
                return Ok(());
            }
        }
        let mut r = self.rotation.lock().await;
        let heads = self.writer.heads().await?;
        let Some(head) = heads.get(&LogId::new(AUDIT_LOG)).cloned() else {
            return Ok(());
        };
        let age = now
            .signed_duration_since(r.opened_at)
            .to_std()
            .unwrap_or_default();
        let rotate = head.offset > 0
            && (head.offset >= self.settings.segment_max_bytes
                || age >= self.settings.segment_max_age);
        // Only the lock holder takes from the count, so it never goes below
        // what other appends added meanwhile.
        if self.due.since_head.load(Ordering::Acquire) >= every {
            self.due.since_head.fetch_sub(every, Ordering::AcqRel);
            crash_point!(H1);
            self.save_head(r.active_first_seq).await?;
            crash_point!(H2);
        }
        if rotate {
            crash_point!(R1);
            let dir = self.dir.clone();
            let old = self
                .writer
                .replace_log(LogId::new(AUDIT_LOG), move |head| {
                    ChainedLog::create(
                        &dir.join(segment_name(head.seq + 1)),
                        &ChainStart {
                            first_seq: head.seq + 1,
                            prev: head.hash.clone(),
                        },
                        valid_record,
                    )
                })
                .await?;
            crash_point!(R2);
            r.active_first_seq = old.seq + 1;
            r.opened_at = now;
            self.due
                .opened_at_ms
                .store(now.timestamp_millis(), Ordering::Release);
        }
        Ok(())
    }

    /// Save `head.json` from a synced point: the head is read first, then
    /// everything up to it is flushed.
    async fn save_head(&self, segment: u64) -> Result<(), AuditError> {
        let heads = self.writer.heads().await?;
        let Some(head) = heads.get(&LogId::new(AUDIT_LOG)) else {
            return Ok(());
        };
        self.writer.flush().await?;
        write_head(
            &self.dir,
            &HeadFile {
                seq: head.seq,
                hash: head.hash.clone(),
                segment,
                offset: head.offset,
            },
        )
    }

    /// Flush and save the head (normal shutdown).
    ///
    /// # Errors
    /// Writer failures or I/O errors.
    pub async fn settle(&self) -> Result<(), AuditError> {
        let r = self.rotation.lock().await;
        self.save_head(r.active_first_seq).await
    }

    /// Retention (T03 §4.4.2): delete sealed segments older than
    /// `retain_days` or beyond `retain_max_bytes`, oldest first. Each one
    /// must continue the chain and verify inside before it is chosen. Then
    /// `audit.pruned` is written (synced), then the anchor, then the files
    /// go, the directory synced after each; [`open_audit`] finishes a
    /// retention that stopped part way. The files are read, verified and
    /// deleted on the blocking pool, under the rotation lock.
    ///
    /// # Errors
    /// [`AuditError::ChainBroken`] when a segment due for deletion does not
    /// verify (nothing is deleted), I/O errors or writer failures.
    pub async fn prune(&self, now: DateTime<Utc>) -> Result<Vec<PathBuf>, AuditError> {
        // Owned: held by the deletion itself, which goes on if this future
        // is dropped.
        let rotation = Arc::clone(&self.rotation).lock_owned().await;
        let (dir, settings) = (self.dir.clone(), self.settings.clone());
        let active = rotation.active_first_seq;
        let DueSegments {
            segments: chosen,
            bytes,
            through: (through, hash),
        } = self
            .blocking(move || due_segments(&dir, &settings, active, now))
            .await?;
        if chosen.is_empty() {
            return Ok(chosen);
        }
        let mut event = AuditEvent::new(
            "audit.pruned",
            Principal::Kernel,
            format!("pruned through seq {through}"),
        );
        event.data = serde_json::json!({
            "through_seq": through,
            "last_hash": hash,
            "segments": chosen.iter().map(|p| p.file_name().unwrap_or_default().to_string_lossy().into_owned()).collect::<Vec<_>>(),
            "bytes": bytes,
        });
        self.writer
            .write(Txn {
                appends: vec![Self::op(event, now)?],
                durability: Durability::Sync,
            })
            .await?;
        let dir = self.dir.clone();
        self.blocking(move || {
            append_anchor(
                &dir,
                &Anchor::Pruned(PrunedAnchor {
                    pruned_through_seq: through,
                    last_hash: hash,
                    ts: now,
                }),
            )?;
            crash_point!(P1);
            for path in &chosen {
                fs::remove_file(path).map_err(io(path))?;
                sync_dir(&dir)?;
            }
            drop(rotation);
            Ok(chosen)
        })
        .await
    }

    /// `work` on the blocking pool.
    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, AuditError> + Send + 'static,
    ) -> Result<T, AuditError> {
        tokio::task::spawn_blocking(work)
            .await
            .map_err(|e| AuditError::Io {
                path: self.dir.clone(),
                source: std::io::Error::other(e),
            })?
    }

    /// Records matching `q` (T03 §4.4.4): with `before_seq`, the newest
    /// ones below it, newest first; otherwise those after `after_seq`,
    /// oldest first. At most `limit`, scanning at most
    /// `query_scan_max_records`. Reads only up to the writer's published
    /// head, taken together with the active segment so a rotation cannot
    /// split them. Blocking I/O: run it on the blocking pool.
    ///
    /// # Errors
    /// I/O errors or writer failures.
    pub async fn query(&self, q: &AuditQuery) -> Result<AuditPage, AuditError> {
        let (active, limit_offset, tail_seq) = {
            let r = self.rotation.lock().await;
            let heads = self.writer.heads().await?;
            let head = heads.get(&LogId::new(AUDIT_LOG));
            (
                r.active_first_seq,
                head.map_or(0, |h| h.offset),
                head.map_or(0, |h| h.seq),
            )
        };
        let max = self.settings.query_scan_max_records;
        let (dir, q) = (self.dir.clone(), q.clone());
        // Up to `max` records read and parsed: never on the async threads
        // (#226 review).
        let mut page = self
            .blocking(move || {
                if q.before_seq.is_some() {
                    scan_newest(&dir, &q, active, limit_offset, tail_seq, max)
                } else {
                    scan_segments(&dir, &q, active, limit_offset, max)
                }
            })
            .await?;
        page.tail_seq = tail_seq;
        Ok(page)
    }

    /// What an export reads (T03-14): the directory, the active segment's
    /// first sequence and how far into it the writer has published, taken
    /// together as for [`AuditLog::query`].
    ///
    /// # Errors
    /// Writer failures.
    pub async fn published(&self) -> Result<Published, AuditError> {
        let r = self.rotation.lock().await;
        let heads = self.writer.heads().await?;
        let head = heads.get(&LogId::new(AUDIT_LOG));
        Ok(Published {
            dir: self.dir.clone(),
            active: r.active_first_seq,
            active_end: head.map_or(0, |h| h.offset),
        })
    }

    /// Wait until a record after `seq` is published, or `deadline`.
    /// `true` when one is (also at once, when it already is); `false` at
    /// the deadline or when the writer stops. Woken by the writer after
    /// each batch it writes ([`Writer::written`]), never by polling.
    ///
    /// # Errors
    /// Writer failures.
    pub async fn wait_after(
        &self,
        seq: u64,
        deadline: tokio::time::Instant,
    ) -> Result<bool, AuditError> {
        // Subscribe before the first look: a write in between still wakes.
        let mut written = self.writer.written();
        loop {
            written.borrow_and_update();
            if self.tail_seq().await? > seq {
                return Ok(true);
            }
            match tokio::time::timeout_at(deadline, written.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => return Ok(false),
            }
        }
    }

    /// The sequence of the last record the writer has acknowledged.
    ///
    /// # Errors
    /// The writer stopped.
    pub async fn tail_seq(&self) -> Result<u64, AuditError> {
        Ok(self
            .writer
            .heads()
            .await?
            .get(&LogId::new(AUDIT_LOG))
            .map_or(0, |h| h.seq))
    }
}

/// The published part of the audit log at one moment ([`AuditLog::published`]).
#[derive(Debug, Clone)]
pub struct Published {
    dir: PathBuf,
    active: u64,
    active_end: u64,
}

impl Published {
    /// Every published record from `from_seq` on, in order, with its line
    /// as stored (without its LF): `f(record, line)` says whether to go on.
    /// Blocking I/O.
    ///
    /// Nothing is skipped (#272 review): a line that is not a valid record,
    /// is longer than [`chain::MAX_RECORD_BYTES`] (read no further than
    /// that) or lacks its LF ends the walk with [`AuditError::ChainBroken`],
    /// so an export never leaves a stored line out unnoticed. The chain
    /// itself is not checked here: copied byte for byte, a break stays for
    /// `audit verify` to find (F06 §3.5).
    ///
    /// # Errors
    /// [`AuditError::ChainBroken`] as above; the segments cannot be read.
    pub fn each_record(
        &self,
        from_seq: u64,
        mut f: impl FnMut(&AuditRecord, &[u8]) -> bool,
    ) -> Result<(), AuditError> {
        let segments = list_segments(&self.dir)?;
        for (i, (first, path)) in segments.iter().enumerate() {
            if *first > self.active {
                break;
            }
            if segments
                .get(i + 1)
                .is_some_and(|(next, _)| *next <= from_seq && *next <= self.active)
            {
                continue;
            }
            let readable = if *first == self.active {
                self.active_end
            } else {
                u64::MAX
            };
            if !each_stored_record(path, *first, readable, from_seq, &mut f)? {
                break;
            }
        }
        Ok(())
    }

    /// Where quarantines resumed the chain (`resume_seq`, T03 §4.4.3): the
    /// record there does not follow the one before it in sequence.
    ///
    /// # Errors
    /// `anchors.jsonl` cannot be read.
    pub fn quarantine_resumes(&self) -> Result<Vec<u64>, AuditError> {
        Ok(read_anchors(&self.dir, false)?
            .iter()
            .filter_map(|a| match a {
                Anchor::Marker(Marker::Quarantined { resume_seq, .. }) => Some(*resume_seq),
                _ => None,
            })
            .collect())
    }
}

/// One segment's records from `from_seq` for [`Published::each_record`],
/// nothing skipped; `false` when `f` stopped the walk.
fn each_stored_record(
    path: &Path,
    first: u64,
    readable: u64,
    from_seq: u64,
    f: &mut impl FnMut(&AuditRecord, &[u8]) -> bool,
) -> Result<bool, AuditError> {
    #[derive(serde::Deserialize)]
    struct Seq {
        seq: u64,
    }
    let file = File::open(path).map_err(io(path))?;
    let mut reader = BufReader::new(file.take(readable));
    let mut line = Vec::new();
    // The sequence the next line should carry, for the error.
    let mut next = first;
    loop {
        line.clear();
        let n = (&mut reader)
            .take(record_window())
            .read_until(b'\n', &mut line)
            .map_err(io(path))?;
        if n == 0 {
            return Ok(true);
        }
        let broken = |seq: u64| AuditError::ChainBroken {
            first_bad_seq: seq,
            segment: path.to_owned(),
        };
        // Over-long, or cut short.
        let Some(body) = line.strip_suffix(b"\n") else {
            return Err(broken(next));
        };
        let Ok(Seq { seq }) = serde_json::from_slice::<Seq>(body) else {
            return Err(broken(next));
        };
        next = seq.saturating_add(1);
        if seq < from_seq {
            continue;
        }
        // Parsing validates the record too.
        let Ok(record) = serde_json::from_slice::<AuditRecord>(body) else {
            return Err(broken(seq));
        };
        if !f(&record, body) {
            return Ok(false);
        }
    }
}

/// What `GET /v2/audit` filters on (T03 §4.8); every field narrows.
#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    /// Oldest first, after this sequence (ignored with `before_seq`).
    pub after_seq: u64,
    /// Newest first, below this sequence (`u64::MAX`: from the tail).
    pub before_seq: Option<u64>,
    /// Exact kinds, or prefixes written `call.*`.
    pub kinds: Vec<String>,
    pub session: Option<SessionId>,
    pub principal: Option<Principal>,
    pub call: Option<CallId>,
    pub change: Option<ChangeId>,
    pub generation: Option<GenerationId>,
    /// `ts >= since`.
    pub since: Option<DateTime<Utc>>,
    /// `ts < until`.
    pub until: Option<DateTime<Utc>>,
    pub limit: usize,
}

impl AuditQuery {
    fn kind_matches(&self, kind: &str) -> bool {
        self.kinds.is_empty()
            || self.kinds.iter().any(|k| match k.strip_suffix(".*") {
                Some(prefix) => kind
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('.')),
                None => k == kind,
            })
    }

    /// Whether `r` passes every filter.
    #[must_use]
    pub fn matches(&self, r: &AuditRecord) -> bool {
        self.kind_matches(&r.kind)
            && self.session.is_none_or(|s| r.session == Some(s))
            && self.principal.is_none_or(|p| r.principal == p)
            && self.call.is_none_or(|c| r.call == Some(c))
            && self.change.is_none_or(|c| r.change == Some(c))
            && self.generation.is_none_or(|g| r.generation == Some(g))
            && self.since.is_none_or(|t| r.ts >= t)
            && self.until.is_none_or(|t| r.ts < t)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuditPage {
    pub records: Vec<AuditRecord>,
    /// Continue from here when the page was cut short by the scan bound or the limit.
    pub next_after_seq: Option<u64>,
    /// The same for a newest-first page.
    pub next_before_seq: Option<u64>,
    /// The page ended because the scan bound was reached, not the limit.
    pub scan_limit_hit: bool,
    /// The last acknowledged record when the page was read.
    pub tail_seq: u64,
}

/// One segment's complete lines, up to `readable` bytes: `f` sees each
/// line's sequence (read without parsing the rest) and the line, and says
/// whether to go on.
fn each_line(
    path: &Path,
    readable: u64,
    mut f: impl FnMut(u64, &[u8]) -> bool,
) -> Result<(), AuditError> {
    #[derive(serde::Deserialize)]
    struct Seq {
        seq: u64,
    }
    let file = File::open(path).map_err(io(path))?;
    let mut reader = BufReader::new(file.take(readable));
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).map_err(io(path))?;
        if n == 0 || line.last() != Some(&b'\n') {
            return Ok(());
        }
        let body = &line[..line.len() - 1];
        let Ok(Seq { seq }) = serde_json::from_slice::<Seq>(body) else {
            continue;
        };
        if !f(seq, body) {
            return Ok(());
        }
    }
}

/// Newest first below `q.before_seq`: segments from the newest back.
/// Within a segment only the newest records the scan bound still allows
/// are considered (sequences are dense, so the window below `before` is
/// known before reading); older lines are skipped on their sequence alone.
/// When the bound stops the walk, the cursor is the lowest sequence
/// considered, so a page that found nothing still continues (#226 review).
/// `before` is capped just above `tail`, the newest published record: a
/// cursor past it would put the window above every record, and the walk
/// would skip the segment as if it were scanned (#226 re-review).
fn scan_newest(
    dir: &Path,
    q: &AuditQuery,
    active: u64,
    active_end: u64,
    tail: u64,
    max_scan: u64,
) -> Result<AuditPage, AuditError> {
    let mut before = q.before_seq.unwrap_or(u64::MAX).min(tail.saturating_add(1));
    let limit = q.limit.max(1);
    let segments = list_segments(dir)?;
    let mut out: Vec<AuditRecord> = Vec::new();
    let mut scanned = 0_u64;
    let mut lowest = None;
    let mut hit = false;
    for (first, path) in segments.iter().rev() {
        if *first > active || *first >= before {
            continue;
        }
        let readable = if *first == active {
            active_end
        } else {
            u64::MAX
        };
        let budget = max_scan - scanned;
        // `before` is at most one past the newest record, so it is where
        // this segment's records end.
        let end = before;
        let window = end.saturating_sub(budget).max(*first);
        let mut found: std::collections::VecDeque<AuditRecord> = std::collections::VecDeque::new();
        each_line(path, readable, |seq, line| {
            if seq >= end {
                return false;
            }
            if seq < window {
                return true;
            }
            let Ok(r) = serde_json::from_slice::<AuditRecord>(line) else {
                return true;
            };
            scanned += 1;
            lowest = Some(lowest.map_or(seq, |l: u64| l.min(seq)));
            if q.matches(&r) {
                found.push_back(r);
                if found.len() > limit - out.len() {
                    found.pop_front();
                }
            }
            true
        })?;
        out.extend(found.into_iter().rev());
        if out.len() >= limit {
            break;
        }
        if scanned >= max_scan {
            hit = window > *first || segments.iter().any(|(f, _)| f < first);
            break;
        }
        before = *first;
    }
    let next_before_seq = if out.len() >= limit {
        out.last().map(|r| r.seq)
    } else if hit {
        lowest
    } else {
        None
    };
    Ok(AuditPage {
        records: out,
        next_after_seq: None,
        next_before_seq,
        scan_limit_hit: hit,
        tail_seq: 0,
    })
}

/// Oldest first after `q.after_seq`. Whole segments before the cursor are
/// skipped; within one, lines up to the cursor are passed over on their
/// sequence alone, so a filtered follower woken by each batch parses only
/// what is new (#226 re-review), though it still reads the segment from
/// its start.
fn scan_segments(
    dir: &Path,
    q: &AuditQuery,
    active: u64,
    active_end: u64,
    max_scan: u64,
) -> Result<AuditPage, AuditError> {
    let segments = list_segments(dir)?;
    let limit = q.limit.max(1);
    let mut records = Vec::new();
    let mut scanned = 0_u64;
    let mut last_seq = q.after_seq;
    let mut stopped = false;
    for (i, (first, path)) in segments.iter().enumerate() {
        if *first > active {
            break;
        }
        // Skip whole segments that end before the cursor.
        if let Some((next_first, _)) = segments.get(i + 1)
            && *next_first <= q.after_seq.saturating_add(1)
        {
            continue;
        }
        let readable = if *first == active {
            active_end
        } else {
            u64::MAX
        };
        each_line(path, readable, |seq, line| {
            if seq <= q.after_seq {
                return true;
            }
            let Ok(record) = serde_json::from_slice::<AuditRecord>(line) else {
                return true;
            };
            scanned += 1;
            last_seq = record.seq;
            if q.matches(&record) {
                records.push(record);
            }
            stopped = records.len() >= limit || scanned >= max_scan;
            !stopped
        })?;
        if stopped {
            return Ok(AuditPage {
                scan_limit_hit: records.len() < limit,
                records,
                next_after_seq: Some(last_seq),
                next_before_seq: None,
                tail_seq: 0,
            });
        }
    }
    // The end: a follower continues after the last record read, matching
    // or not, so it never reads the same unmatched records again.
    Ok(AuditPage {
        records,
        next_after_seq: (last_seq > q.after_seq).then_some(last_seq),
        next_before_seq: None,
        scan_limit_hit: false,
        tail_seq: 0,
    })
}
