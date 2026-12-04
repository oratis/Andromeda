//! The audit log (T03 §4.4): segments, rotation, startup verification and
//! quarantine, retention anchors, and queries.
//!
//! Segments are `kernel/audit/<first_seq:020>.jsonl`, one [`AuditRecord`]
//! per line, chained across segments. `head.json` speeds up the startup
//! check; `anchors.jsonl` records what retention removed and where a
//! quarantine resumed the chain, so verification can bridge both.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use andromeda_core::audit::{GENESIS_HASH, previous_line_hash};
use andromeda_core::{AuditRecord, CallId, ChangeId, GenerationId, Principal, SessionId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::chain::{self, ChainError, ChainHead, ChainStart, ChainedLog, Recovery};
use crate::writer::{Append, Durability, LogId, Txn, Writer, WriterError};

/// The writer's name for the active audit segment.
pub const AUDIT_LOG: &str = "audit";

/// The 00 §7 event registry. Appending any other kind is refused.
pub const EVENT_KINDS: &[&str] = &[
    "daemon.started",
    "daemon.stopping",
    "posture.determined",
    "session.created",
    "session.closed",
    "session.tainted",
    "session.resigned",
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
    "generation.activated",
    "generation.rolled_back",
    "generation.marked_good",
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
    "budget.exceeded",
    "service.started",
    "service.exited",
    "service.restarted",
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

/// The record check every segment line must pass.
#[must_use]
pub fn valid_record(line: &[u8]) -> bool {
    serde_json::from_slice::<AuditRecord>(line).is_ok_and(|r| r.validate().is_ok())
}

#[must_use]
pub fn segment_name(first_seq: u64) -> String {
    format!("{first_seq:020}.jsonl")
}

/// Segments sorted by their first sequence number.
///
/// # Errors
/// The directory cannot be read.
pub fn list_segments(dir: &Path) -> Result<Vec<(u64, PathBuf)>, AuditError> {
    let mut segments = Vec::new();
    for entry in fs::read_dir(dir).map_err(io(dir))? {
        let path = entry.map_err(io(dir))?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(first) = name
            .strip_suffix(".jsonl")
            .filter(|stem| stem.len() == 20 && stem.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|stem| stem.parse::<u64>().ok())
        {
            segments.push((first, path));
        }
    }
    segments.sort();
    Ok(segments)
}

/// One line of `anchors.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Anchor {
    /// Retention removed every record up to and including this one.
    Pruned {
        pruned_through_seq: u64,
        last_hash: String,
        ts: DateTime<Utc>,
    },
    /// A broken chain was quarantined: the chain resumes at `resume_seq`
    /// (never reusing a number) after the record `after_seq`/`after_hash`.
    Quarantined {
        first_bad_seq: u64,
        after_seq: u64,
        after_hash: String,
        resume_seq: u64,
        quarantined: Vec<String>,
        ts: DateTime<Utc>,
    },
}

fn read_anchors(dir: &Path) -> Result<Vec<Anchor>, AuditError> {
    let path = dir.join("anchors.jsonl");
    match fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(AuditError::Io { path, source: e }),
        Ok(text) => text
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                serde_json::from_str(l)
                    .map_err(|e| AuditError::Invalid(format!("anchors.jsonl: {e}")))
            })
            .collect(),
    }
}

fn append_anchor(dir: &Path, anchor: &Anchor) -> Result<(), AuditError> {
    let path = dir.join("anchors.jsonl");
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&path).map_err(io(&path))?;
    let mut line = serde_json::to_vec(anchor).map_err(|e| AuditError::Invalid(e.to_string()))?;
    line.push(b'\n');
    file.write_all(&line).map_err(io(&path))?;
    file.sync_all().map_err(io(&path))?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(io(dir))
}

/// `head.json`: the last settled record, only to shorten the startup walk.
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
    let path = dir.join("head.json");
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp).map_err(io(&tmp))?;
    let text = serde_json::to_vec(head).map_err(|e| AuditError::Invalid(e.to_string()))?;
    file.write_all(&text).map_err(io(&tmp))?;
    file.sync_all().map_err(io(&tmp))?;
    fs::rename(&tmp, &path).map_err(io(&path))?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(io(dir))
}

fn read_head(dir: &Path) -> Option<HeadFile> {
    serde_json::from_slice(&fs::read(dir.join("head.json")).ok()?).ok()
}

/// The last complete record of a sealed segment: (seq, hash, ts).
fn last_record(path: &Path) -> Result<Option<(u64, String, DateTime<Utc>)>, AuditError> {
    let mut file = File::open(path).map_err(io(path))?;
    let len = file.metadata().map_err(io(path))?.len();
    let window = len.min(chain::MAX_RECORD_BYTES as u64 + 1);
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

/// The first record of a segment: (seq, prev).
fn first_record(path: &Path) -> Result<Option<(u64, String)>, AuditError> {
    let mut reader = BufReader::new(File::open(path).map_err(io(path))?);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(io(path))?;
    Ok(
        serde_json::from_str::<AuditRecord>(line.trim_end_matches('\n'))
            .ok()
            .map(|r| (r.seq, r.prev)),
    )
}

/// What startup verification found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainStatus {
    Intact,
    /// Broken segments were moved aside and the chain resumed (`quarantine` policy).
    Quarantined {
        first_bad_seq: u64,
        last_good_seq: u64,
        moved: Vec<PathBuf>,
    },
}

#[derive(Debug)]
pub struct OpenedAudit {
    pub log: ChainedLog,
    /// The active segment's first sequence number.
    pub active_first_seq: u64,
    pub recovery: Recovery,
    pub status: ChainStatus,
    /// Whether `head.json` shortened the walk.
    pub resumed_from_head: bool,
}

/// Startup step 6 (T03 §4.4.3): check segment continuity, walk the active
/// segment (from `head.json` when it is valid), repair a torn tail, and
/// handle a broken chain by policy.
///
/// # Errors
/// I/O errors; [`AuditError::ChainBroken`] under the `refuse` policy.
#[allow(clippy::too_many_lines)] // the §4.4.3 steps in order
pub fn open_audit(
    dir: &Path,
    settings: &AuditSettings,
    now: DateTime<Utc>,
) -> Result<OpenedAudit, AuditError> {
    let anchors = read_anchors(dir)?;
    let pruned = anchors.iter().rev().find_map(|a| match a {
        Anchor::Pruned {
            pruned_through_seq,
            last_hash,
            ..
        } => Some((*pruned_through_seq, last_hash.clone())),
        Anchor::Quarantined { .. } => None,
    });
    let bridged = |after_seq: u64, after_hash: &str, next_first: u64| {
        anchors.iter().any(|a| {
            matches!(a, Anchor::Quarantined { after_seq: s, after_hash: h, resume_seq: r, .. }
                if *s == after_seq && h == after_hash && *r == next_first)
        })
    };
    let segments = list_segments(dir)?;
    let Some((active_first, active_path)) = segments.last().cloned() else {
        let start = pruned.map_or_else(ChainStart::genesis, |(seq, hash)| ChainStart {
            first_seq: seq + 1,
            prev: hash,
        });
        let path = dir.join(segment_name(start.first_seq));
        return Ok(OpenedAudit {
            log: ChainedLog::create(&path, &start, valid_record)?,
            active_first_seq: start.first_seq,
            recovery: Recovery::Clean,
            status: ChainStatus::Intact,
            resumed_from_head: false,
        });
    };

    // Continuity of the sealed segments, by their boundary records.
    let mut expected = match &pruned {
        Some((seq, hash)) => (*seq, hash.clone()),
        None => (0, GENESIS_HASH.to_owned()),
    };
    let mut break_at: Option<(usize, u64)> = None;
    for (i, (first, path)) in segments.iter().enumerate() {
        let start_ok = match first_record(path)? {
            Some((seq, prev)) => {
                seq == *first
                    && prev == expected.1
                    && (seq == expected.0 + 1 || bridged(expected.0, &expected.1, seq))
            }
            // An empty active segment is fine; an empty sealed one is not.
            None => i + 1 == segments.len() && *first == expected.0 + 1,
        };
        if !start_ok {
            break_at = Some((i, expected.0 + 1));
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
        first_seq: active_first,
        prev: expected.1.clone(),
    };
    let opened = if break_at.is_none() {
        let head = read_head(dir).filter(|h| h.segment == active_first);
        let resumed = head.as_ref().and_then(|h| {
            let from = ChainHead {
                seq: h.seq,
                hash: h.hash.clone(),
                offset: h.offset,
            };
            ChainedLog::open_from(&active_path, &from, valid_record).ok()
        });
        match resumed {
            Some((log, recovery)) => Ok((log, recovery, true)),
            None => ChainedLog::open(&active_path, &active_start, valid_record)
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
        Ok((log, recovery, resumed_from_head)) => Ok(OpenedAudit {
            log,
            active_first_seq: active_first,
            recovery,
            status: ChainStatus::Intact,
            resumed_from_head,
        }),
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
            if settings.on_broken_chain == OnBrokenChain::Refuse {
                return Err(AuditError::ChainBroken {
                    first_bad_seq: expected_seq,
                    segment: path,
                });
            }
            quarantine(
                dir,
                &segments,
                index,
                expected_seq,
                &expected_before(&segments, index, pruned.as_ref())?,
                now,
            )
        }
        Err(e) => Err(e.into()),
    }
}

/// The last record before segment `index`: the end of the previous segment,
/// or the last pruning anchor, or the genesis.
fn expected_before(
    segments: &[(u64, PathBuf)],
    index: usize,
    pruned: Option<&(u64, String)>,
) -> Result<(u64, String), AuditError> {
    if index > 0
        && let Some((seq, hash, _)) = last_record(&segments[index - 1].1)?
    {
        return Ok((seq, hash));
    }
    Ok(pruned
        .cloned()
        .unwrap_or_else(|| (0, GENESIS_HASH.to_owned())))
}

fn quarantine(
    dir: &Path,
    segments: &[(u64, PathBuf)],
    index: usize,
    first_bad_seq: u64,
    good: &(u64, String),
    now: DateTime<Utc>,
) -> Result<OpenedAudit, AuditError> {
    let target = dir
        .join("quarantine")
        .join(now.format("%Y%m%dT%H%M%S%.3fZ").to_string());
    fs::create_dir_all(&target).map_err(io(&target))?;
    // Never reuse a sequence number: resume after the largest one seen.
    let mut max_seen = good.0;
    let mut moved = Vec::new();
    for (first, path) in &segments[index..] {
        // A segment name says its first record had this number, if it exists.
        max_seen = max_seen.max(first.saturating_sub(1));
        if let Ok(text) = fs::read(path) {
            for line in text.split(|b| *b == b'\n') {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(line)
                    && let Some(seq) = v.get("seq").and_then(serde_json::Value::as_u64)
                {
                    max_seen = max_seen.max(seq);
                }
            }
        }
        let to = target.join(path.file_name().unwrap_or_default());
        fs::rename(path, &to).map_err(io(path))?;
        moved.push(to);
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io(dir))?;
    let resume = max_seen + 1;
    append_anchor(
        dir,
        &Anchor::Quarantined {
            first_bad_seq,
            after_seq: good.0,
            after_hash: good.1.clone(),
            resume_seq: resume,
            quarantined: moved.iter().map(|p| p.display().to_string()).collect(),
            ts: now,
        },
    )?;
    let _ = fs::remove_file(dir.join("head.json"));
    let start = ChainStart {
        first_seq: resume,
        prev: good.1.clone(),
    };
    let log = ChainedLog::create(&dir.join(segment_name(resume)), &start, valid_record)?;
    Ok(OpenedAudit {
        log,
        active_first_seq: resume,
        recovery: Recovery::Clean,
        status: ChainStatus::Quarantined {
            first_bad_seq,
            last_good_seq: good.0,
            moved,
        },
        resumed_from_head: false,
    })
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
    since_head: u64,
}

/// Append handle for the audit log, cheap to clone.
#[derive(Clone)]
pub struct AuditLog {
    writer: Writer,
    dir: PathBuf,
    settings: AuditSettings,
    rotation: Arc<Mutex<Rotation>>,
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
    #[must_use]
    pub fn new(
        writer: Writer,
        dir: &Path,
        settings: AuditSettings,
        active_first_seq: u64,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            writer,
            dir: dir.to_owned(),
            settings,
            rotation: Arc::new(Mutex::new(Rotation {
                active_first_seq,
                opened_at: now,
                since_head: 0,
            })),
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
            let record = AuditRecord {
                v: 1,
                seq: ctx.seq,
                ts,
                prev: ctx.prev.to_owned(),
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
        }))
    }

    /// Append one event and return its sequence number.
    ///
    /// # Errors
    /// Unknown kinds, writer failures and rotation failures.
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
        let seq = ack.assigned[0].seq;
        self.after_append(now).await?;
        Ok(seq)
    }

    /// Rotate when the active segment is too large or too old, and save the
    /// head every `head_every_records`. Call after appends made through [`AuditLog::op`].
    ///
    /// # Errors
    /// Writer failures or I/O errors.
    pub async fn after_append(&self, now: DateTime<Utc>) -> Result<(), AuditError> {
        let heads = self.writer.heads().await?;
        let Some(head) = heads.get(&LogId::new(AUDIT_LOG)).cloned() else {
            return Ok(());
        };
        let (rotate, save_head, active) = {
            let mut r = self.rotation.lock().unwrap_or_else(PoisonError::into_inner);
            r.since_head += 1;
            let age = now
                .signed_duration_since(r.opened_at)
                .to_std()
                .unwrap_or_default();
            let rotate = head.offset >= self.settings.segment_max_bytes
                || age >= self.settings.segment_max_age;
            let save = r.since_head >= self.settings.head_every_records;
            if save {
                r.since_head = 0;
            }
            (rotate && head.offset > 0, save, r.active_first_seq)
        };
        if save_head {
            self.save_head(active, &head)?;
        }
        if rotate {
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
            let mut r = self.rotation.lock().unwrap_or_else(PoisonError::into_inner);
            r.active_first_seq = old.seq + 1;
            r.opened_at = now;
        }
        Ok(())
    }

    fn save_head(&self, segment: u64, head: &ChainHead) -> Result<(), AuditError> {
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
        self.writer.flush().await?;
        let heads = self.writer.heads().await?;
        if let Some(head) = heads.get(&LogId::new(AUDIT_LOG)) {
            let active = self
                .rotation
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .active_first_seq;
            self.save_head(active, head)?;
        }
        Ok(())
    }

    /// Retention (T03 §4.4.2): delete sealed segments older than
    /// `retain_days` or beyond `retain_max_bytes`, oldest first. An anchor is
    /// synced before each deletion, then `audit.pruned` is written.
    ///
    /// # Errors
    /// I/O errors or writer failures.
    pub async fn prune(&self, now: DateTime<Utc>) -> Result<Vec<PathBuf>, AuditError> {
        let active = self
            .rotation
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active_first_seq;
        let segments = list_segments(&self.dir)?;
        let mut sizes: Vec<(u64, PathBuf, u64)> = segments
            .into_iter()
            .map(|(first, path)| {
                let size = fs::metadata(&path).map_or(0, |m| m.len());
                (first, path, size)
            })
            .collect();
        let mut total: u64 = sizes.iter().map(|s| s.2).sum();
        let cutoff = now - chrono::Duration::days(i64::from(self.settings.retain_days));
        let mut removed = Vec::new();
        let mut through = None;
        for (first, path, size) in sizes.drain(..) {
            if first >= active {
                break;
            }
            let Some((seq, hash, ts)) = last_record(&path)? else {
                break;
            };
            if ts >= cutoff && total <= self.settings.retain_max_bytes {
                break;
            }
            append_anchor(
                &self.dir,
                &Anchor::Pruned {
                    pruned_through_seq: seq,
                    last_hash: hash.clone(),
                    ts: now,
                },
            )?;
            fs::remove_file(&path).map_err(io(&path))?;
            total = total.saturating_sub(size);
            through = Some((seq, hash));
            removed.push(path);
        }
        if let Some((seq, hash)) = through {
            File::open(&self.dir)
                .and_then(|d| d.sync_all())
                .map_err(io(&self.dir))?;
            let mut event = AuditEvent::new(
                "audit.pruned",
                Principal::Kernel,
                format!("pruned through seq {seq}"),
            );
            event.data = serde_json::json!({
                "through_seq": seq,
                "last_hash": hash,
                "segments": removed.iter().map(|p| p.file_name().unwrap_or_default().to_string_lossy().into_owned()).collect::<Vec<_>>(),
            });
            self.append(event, Durability::Sync, now).await?;
        }
        Ok(removed)
    }

    /// Records with `seq > after_seq`, optionally of some kinds or one
    /// session, at most `limit`, scanning at most `query_scan_max_records`.
    /// Reads only up to the writer's published head. Blocking: run it on the
    /// blocking pool.
    ///
    /// # Errors
    /// I/O errors or writer failures.
    pub async fn query(&self, q: &AuditQuery) -> Result<AuditPage, AuditError> {
        let heads = self.writer.heads().await?;
        let limit_offset = heads.get(&LogId::new(AUDIT_LOG)).map_or(0, |h| h.offset);
        let active = self
            .rotation
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active_first_seq;
        scan_segments(
            &self.dir,
            q,
            active,
            limit_offset,
            self.settings.query_scan_max_records,
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    pub after_seq: u64,
    pub kinds: Vec<String>,
    pub session: Option<SessionId>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuditPage {
    pub records: Vec<AuditRecord>,
    /// Continue from here when the page was cut short by the scan bound or the limit.
    pub next_after_seq: Option<u64>,
}

fn scan_segments(
    dir: &Path,
    q: &AuditQuery,
    active: u64,
    active_end: u64,
    max_scan: u64,
) -> Result<AuditPage, AuditError> {
    let segments = list_segments(dir)?;
    let mut records = Vec::new();
    let mut scanned = 0_u64;
    let mut last_seq;
    for (i, (first, path)) in segments.iter().enumerate() {
        // Skip whole segments that end before the cursor.
        if let Some((next_first, _)) = segments.get(i + 1)
            && *next_first <= q.after_seq + 1
        {
            continue;
        }
        let file = File::open(path).map_err(io(path))?;
        let readable = if *first == active {
            active_end
        } else {
            u64::MAX
        };
        let mut reader = BufReader::new(file.take(readable));
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = reader.read_until(b'\n', &mut line).map_err(io(path))?;
            if n == 0 || line.last() != Some(&b'\n') {
                break;
            }
            let Ok(record) = serde_json::from_slice::<AuditRecord>(&line[..line.len() - 1]) else {
                continue;
            };
            if record.seq <= q.after_seq {
                continue;
            }
            scanned += 1;
            last_seq = record.seq;
            let kind_ok = q.kinds.is_empty() || q.kinds.contains(&record.kind);
            let session_ok = q.session.is_none_or(|s| record.session == Some(s));
            if kind_ok && session_ok {
                records.push(record);
            }
            if records.len() >= q.limit.max(1) || scanned >= max_scan {
                return Ok(AuditPage {
                    records,
                    next_after_seq: Some(last_seq),
                });
            }
        }
    }
    Ok(AuditPage {
        records,
        next_after_seq: None,
    })
}
