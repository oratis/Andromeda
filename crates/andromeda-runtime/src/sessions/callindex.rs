//! The per-session call index (T03 §4.4.6, release item 18): finding a
//! call that left the memory window without folding the whole log.
//!
//! The log is cut into blocks of [`CALL_BLOCK`] records. For each sealed
//! block the kernel holds, in memory only ([`CallIndex`], never read from
//! disk): where it starts and ends, the hash before its first line and of
//! its last line, the envelope in force at its start, and the hash of the
//! call IDs it mentions. Those IDs (every `call`, `outcome` and `executed`
//! record's call) are in a sidecar file per block, `calls/<block>.idx` in
//! the session directory, written once, atomically, when the block seals.
//!
//! The anchors come from hashes the kernel itself established: the genesis
//! pass of startup recovery ([`Builder`], fed by that pass), the hash of
//! each record its own writer acknowledged ([`CallIndex::appended`]), or a
//! verified genesis pass of a lookup that had none. A lookup reads the
//! sidecar, uses a block's list only when it hashes to the held value
//! (otherwise it does not decide: [`Lookup::Sidecar`]), then reads the
//! blocks that mention the call and the unsealed tail, each line checked:
//! the seq follows on, each `prev` is the hash of the line before, the
//! first matches the held hash before the block and the last the held hash
//! at its end (for the tail, the writer's last acknowledged record). Every
//! byte an answer depends on is therefore verified against the kernel's own
//! hashes. Blocks the lookup does not read are not checked by it: the next
//! full read (a closed session's load, `GET ?calls=` past the window, a
//! full scan here) or startup recovery checks them from genesis.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use andromeda_core::{CallId, Envelope, EnvelopeId, GenerationId};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::record::{SessionLine, SessionRec};
use super::state::{CallEntry, CallTrail};
use crate::chain::ChainHead;

/// Records per block.
pub const CALL_BLOCK: u64 = 1024;

/// The sidecar directory in a session directory.
pub const CALLS_DIR: &str = "calls";

const EVENTS: &str = "events.jsonl";

type Hash = [u8; 32];
type Key = [u8; 16];

const GENESIS: Hash = [0; 32];

/// The envelope in force at a point of the log: what a call's entry takes
/// from it (`CallEntry::decided`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvMark {
    pub id: EnvelopeId,
    pub generation: GenerationId,
    pub posture_digest: String,
}

impl EnvMark {
    #[must_use]
    pub fn of(env: &Envelope) -> Arc<Self> {
        Arc::new(Self {
            id: env.id,
            generation: env.generation,
            posture_digest: env.posture_digest.clone(),
        })
    }
}

/// One sealed block, as the kernel holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Block {
    first_seq: u64,
    start: u64,
    prev: Hash,
    end: u64,
    last: Hash,
    envelope: Option<Arc<EnvMark>>,
    ids: Hash,
}

/// A session's call index: the sealed blocks and where the unsealed tail
/// starts, and the last record the kernel wrote or verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallIndex {
    block: u64,
    sealed: Vec<Block>,
    tail_first_seq: u64,
    tail_start: u64,
    tail_prev: Hash,
    tail_envelope: Option<Arc<EnvMark>>,
    last_seq: u64,
    last: Hash,
}

/// What a lookup through the index found.
#[derive(Debug, PartialEq)]
pub enum Lookup {
    /// The call's entry as the full scan would give it, or `None`: the
    /// log has no record of it.
    Answer(Option<Box<CallEntry>>),
    /// A sidecar block was missing or did not hash to the held value: no
    /// answer from the index (never `None` on its word).
    Sidecar { mismatched: usize, missing: usize },
}

/// Why a read through the index failed.
#[derive(Debug)]
pub enum Fault {
    /// The log is not what the kernel's hashes say: handled as a log that
    /// fails its check (T03 §4.3.4).
    Corrupt(String),
    Io(PathBuf, std::io::Error),
}

fn sha(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

fn unhex(s: &str) -> Option<Hash> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = digit(b[2 * i])? << 4 | digit(b[2 * i + 1])?;
    }
    Some(out)
}

fn key(call: CallId) -> Key {
    uuid::Uuid::parse_str(&call.to_string()).map_or([0; 16], uuid::Uuid::into_bytes)
}

fn block_file(dir: &Path, n: usize) -> PathBuf {
    dir.join(CALLS_DIR).join(format!("{n:06}.idx"))
}

fn io_at(path: &Path) -> impl FnOnce(std::io::Error) -> Fault + '_ {
    move |e| Fault::Io(path.to_owned(), e)
}

/// Write block `n`'s ID list (sorted, 16 bytes each) atomically: a
/// temporary file, synced, renamed, the directory synced; a crash leaves
/// it missing, never torn. Skipped when the file already holds exactly it.
fn write_block(dir: &Path, n: usize, ids: &[Key], block: u64) -> Result<Sidecar, Fault> {
    let bytes: Vec<u8> = ids.iter().flatten().copied().collect();
    let path = block_file(dir, n);
    let found = match read_capped(&path, block) {
        Ok(Some(have)) if have == bytes => return Ok(Sidecar::Held),
        Ok(_) => Sidecar::Mismatched,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Sidecar::Missing,
        Err(e) => return Err(io_at(&path)(e)),
    };
    let calls = dir.join(CALLS_DIR);
    match fs::DirBuilder::new().mode(0o700).create(&calls) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(io_at(&calls)(e)),
        _ => {}
    }
    let tmp = calls.join(format!(".{n:06}.{}.tmp", uuid::Uuid::new_v4()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io_at(&tmp))?;
    file.write_all(&bytes).map_err(io_at(&tmp))?;
    file.sync_all().map_err(io_at(&tmp))?;
    drop(file);
    fs::rename(&tmp, &path).map_err(io_at(&path))?;
    File::open(&calls)
        .and_then(|d| d.sync_all())
        .map_err(io_at(&calls))?;
    Ok(found)
}

/// What a block's sidecar file held before [`write_block`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sidecar {
    Held,
    Missing,
    Mismatched,
}

/// The most a block's ID list can be: one 16-byte ID per record.
fn max_list_bytes(block: u64) -> u64 {
    block.saturating_mul(16)
}

/// A sidecar file's bytes, read only up to what a block's list can be:
/// `None` when it is larger (a mismatch, never read whole).
fn read_capped(path: &Path, block: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read as _;
    let limit = max_list_bytes(block);
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= limit).then_some(bytes))
}

/// A sidecar's bytes for the offline check, as [`read_capped`] but never
/// following a link and never blocking: opened without following a link
/// and non-blocking (a FIFO planted there would otherwise hang the open),
/// and read only when it is a regular file. `None` when it is not one, or
/// is larger than a block's list can be.
fn read_sidecar(path: &Path, block: u64) -> std::io::Result<Option<Vec<u8>>> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read as _;
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let limit = max_list_bytes(block);
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= limit).then_some(bytes))
}

/// Temporary block files a crash left behind.
pub(super) fn remove_stale_temporaries(dir: &Path) -> std::io::Result<()> {
    let Ok(entries) = fs::read_dir(dir.join(CALLS_DIR)) else {
        return Ok(());
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        if name.to_string_lossy().ends_with(".tmp") {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Just what the index needs of a line: its chain fields and which call or
/// envelope it names. Everything else is skipped, not built.
#[derive(Deserialize)]
struct LightLine {
    seq: u64,
    prev: String,
    rec: LightRec,
}

#[derive(Deserialize)]
struct LightRec {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    decision: Option<LightDecision>,
    #[serde(default)]
    call: Option<CallId>,
    #[serde(default)]
    envelope: Option<LightEnvelope>,
}

#[derive(Deserialize)]
struct LightDecision {
    call: CallId,
}

#[derive(Deserialize)]
struct LightEnvelope {
    id: EnvelopeId,
    generation: GenerationId,
    posture_digest: String,
}

impl LightRec {
    /// The call a `call`, `outcome` or `executed` record is about.
    fn call(&self) -> Option<CallId> {
        match self.kind.as_str() {
            "call" => self.decision.as_ref().map(|d| d.call),
            "outcome" | "executed" => self.call,
            _ => None,
        }
    }

    /// The envelope an `opened` or `resigned` record puts in force.
    fn envelope(&self) -> Option<Arc<EnvMark>> {
        match self.kind.as_str() {
            "opened" | "resigned" => self.envelope.as_ref().map(|e| {
                Arc::new(EnvMark {
                    id: e.id,
                    generation: e.generation,
                    posture_digest: e.posture_digest.clone(),
                })
            }),
            _ => None,
        }
    }
}

/// Where a verified read of a range ended.
struct Ended {
    seq: u64,
    hash: Hash,
    offset: u64,
}

/// Read the lines of `events` from `start` (to `end`, or to the end of the
/// file), checking each: the seq follows on from `first_seq`, its `prev` is
/// the hash of the line before (`prev` for the first). `f` sees each line.
fn read_range(
    events: &Path,
    start: u64,
    end: Option<u64>,
    first_seq: u64,
    prev: Hash,
    mut f: impl FnMut(&LightLine, &[u8]) -> Result<(), String>,
) -> Result<Ended, Fault> {
    let mut file = File::open(events).map_err(io_at(events))?;
    file.seek(SeekFrom::Start(start)).map_err(io_at(events))?;
    let mut reader = BufReader::new(file);
    let mut at = Ended {
        seq: first_seq - 1,
        hash: prev,
        offset: start,
    };
    let mut buf = Vec::new();
    loop {
        if end.is_some_and(|e| at.offset >= e) {
            break;
        }
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).map_err(io_at(events))?;
        if n == 0 {
            break;
        }
        let Some(body) = buf.strip_suffix(b"\n") else {
            return Err(Fault::Corrupt(format!(
                "an unfinished line at byte {}",
                at.offset
            )));
        };
        let line: LightLine = serde_json::from_slice(body)
            .map_err(|e| Fault::Corrupt(format!("the line at byte {}: {e}", at.offset)))?;
        if line.seq != at.seq + 1 || unhex(&line.prev) != Some(at.hash) {
            return Err(Fault::Corrupt(format!(
                "the line at byte {} does not continue the kernel's chain",
                at.offset
            )));
        }
        f(&line, body).map_err(Fault::Corrupt)?;
        at = Ended {
            seq: line.seq,
            hash: sha(body),
            offset: at.offset + n as u64,
        };
    }
    Ok(at)
}

/// Follow `line` for `trail`: an envelope record puts its envelope in
/// force; a record about the call is read in full and followed.
fn follow(
    trail: &mut CallTrail,
    envelope: &mut Option<Arc<EnvMark>>,
    call: CallId,
    line: &LightLine,
    body: &[u8],
) -> Result<(), String> {
    if let Some(env) = line.rec.envelope() {
        *envelope = Some(env);
    }
    if line.rec.call() == Some(call) {
        let full: SessionLine = super::record::parse_line(body).map_err(|e| e.to_string())?;
        let env = envelope
            .as_deref()
            .ok_or("a call before the session's envelope")?;
        trail.follow_under(env.id, env.generation, &env.posture_digest, &full)?;
    }
    Ok(())
}

impl CallIndex {
    /// A new session's index after its `opened` record (seq, hash).
    #[must_use]
    pub fn opened(block: u64, seq: u64, hash: &str) -> Option<Self> {
        let mut index = Self {
            block: block.max(1),
            sealed: Vec::new(),
            tail_first_seq: 1,
            tail_start: 0,
            tail_prev: GENESIS,
            tail_envelope: None,
            last_seq: 0,
            last: GENESIS,
        };
        index.appended(seq, hash).then_some(())?;
        Some(index)
    }

    /// The kernel's writer acknowledged record `seq` with `hash`: the next
    /// one, or the index no longer follows the log (`false`: drop it).
    pub fn appended(&mut self, seq: u64, hash: &str) -> bool {
        match unhex(hash) {
            Some(h) if seq == self.last_seq + 1 => {
                self.last_seq = seq;
                self.last = h;
                true
            }
            _ => false,
        }
    }

    /// The tail holds a whole block: time to seal it.
    #[must_use]
    pub fn full(&self) -> bool {
        (self.last_seq + 1).saturating_sub(self.tail_first_seq) >= self.block
    }

    /// The last record the index follows.
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// The bytes one sealed block takes in memory (T03 §4.12): its anchors;
    /// the envelope it starts under is shared with the blocks around it.
    #[must_use]
    pub const fn block_bytes() -> usize {
        std::mem::size_of::<Block>()
    }

    /// How many sealed blocks it holds.
    #[must_use]
    pub fn sealed_blocks(&self) -> usize {
        self.sealed.len()
    }

    /// `head` (the writer's) is the last record the index follows.
    #[must_use]
    pub fn at_head(&self, head: &ChainHead) -> bool {
        head.seq == self.last_seq && unhex(&head.hash) == Some(self.last)
    }

    /// Seal the full tail, which ends at byte `end` of the log (the
    /// writer's head, at the last acknowledged record): read it back,
    /// checked from the held hash before it to the acknowledged hash of its
    /// last record, write its ID list, and start the next tail under
    /// `next` (the envelope in force after it).
    ///
    /// # Errors
    /// The block does not read back as the kernel wrote it, or I/O.
    pub fn seal(&mut self, dir: &Path, end: u64, next: Arc<EnvMark>) -> Result<(), Fault> {
        let events = dir.join(EVENTS);
        let mut ids = BTreeSet::new();
        let ended = read_range(
            &events,
            self.tail_start,
            Some(end),
            self.tail_first_seq,
            self.tail_prev,
            |line, _| {
                if let Some(c) = line.rec.call() {
                    ids.insert(key(c));
                }
                Ok(())
            },
        )?;
        if ended.seq != self.last_seq || ended.hash != self.last || ended.offset != end {
            return Err(Fault::Corrupt(
                "the block does not end at the record the writer acknowledged".into(),
            ));
        }
        let ids: Vec<Key> = ids.into_iter().collect();
        write_block(dir, self.sealed.len(), &ids, self.block)?;
        self.sealed.push(Block {
            first_seq: self.tail_first_seq,
            start: self.tail_start,
            prev: self.tail_prev,
            end,
            last: self.last,
            envelope: self.tail_envelope.take(),
            ids: sha(&ids.concat()),
        });
        self.tail_first_seq = self.last_seq + 1;
        self.tail_start = end;
        self.tail_prev = self.last;
        self.tail_envelope = Some(next);
        Ok(())
    }

    /// The same anchors as `other` (a fresh build from a verified genesis
    /// pass): blocks, tail and last record.
    #[must_use]
    pub fn same_anchors(&self, other: &Self) -> bool {
        self == other
    }

    /// Look `call` up in the session directory `dir`.
    ///
    /// # Errors
    /// A block read does not match the kernel's hashes ([`Fault::Corrupt`]),
    /// or I/O.
    pub fn lookup(&self, dir: &Path, call: CallId) -> Result<Lookup, Fault> {
        let wanted = key(call);
        let (mut mismatched, mut missing) = (0, 0);
        let mut hits = Vec::new();
        for (n, block) in self.sealed.iter().enumerate() {
            let path = block_file(dir, n);
            match read_capped(&path, self.block) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing += 1,
                Err(e) => return Err(Fault::Io(path, e)),
                // Larger than a block's list can be, or not the held list.
                Ok(None) => mismatched += 1,
                Ok(Some(bytes)) if bytes.len() % 16 != 0 || sha(&bytes) != block.ids => {
                    mismatched += 1;
                }
                Ok(Some(bytes)) => {
                    let (ids, _) = bytes.as_chunks::<16>();
                    if ids.binary_search(&wanted).is_ok() {
                        hits.push(n);
                    }
                }
            }
        }
        if mismatched + missing > 0 {
            return Ok(Lookup::Sidecar {
                mismatched,
                missing,
            });
        }
        let events = dir.join(EVENTS);
        let mut trail = CallTrail::new(call);
        for n in hits {
            let block = &self.sealed[n];
            let mut envelope = block.envelope.clone();
            let ended = read_range(
                &events,
                block.start,
                Some(block.end),
                block.first_seq,
                block.prev,
                |line, body| follow(&mut trail, &mut envelope, call, line, body),
            )?;
            if ended.seq + 1 != block.first_seq + self.block
                || ended.hash != block.last
                || ended.offset != block.end
            {
                return Err(Fault::Corrupt(format!(
                    "block {n} does not end at the hash the kernel holds"
                )));
            }
        }
        if self.last_seq >= self.tail_first_seq {
            let mut envelope = self.tail_envelope.clone();
            let ended = read_range(
                &events,
                self.tail_start,
                None,
                self.tail_first_seq,
                self.tail_prev,
                |line, body| follow(&mut trail, &mut envelope, call, line, body),
            )?;
            if ended.seq != self.last_seq || ended.hash != self.last {
                return Err(Fault::Corrupt(
                    "the log does not end at the last record the kernel wrote".into(),
                ));
            }
        }
        Ok(Lookup::Answer(trail.into_entry().map(Box::new)))
    }
}

/// Builds a [`CallIndex`] from a verified genesis pass: startup recovery's
/// fold, or a lookup's full scan. Holds each sealed block's IDs until
/// [`Builder::finish`] writes them.
#[derive(Debug)]
pub struct Builder {
    block: u64,
    sealed: Vec<(Block, Vec<Key>)>,
    first_seq: u64,
    start: u64,
    prev: Hash,
    start_envelope: Option<Arc<EnvMark>>,
    ids: BTreeSet<Key>,
    envelope: Option<Arc<EnvMark>>,
    last_seq: u64,
    last: Hash,
    broken: bool,
}

impl Builder {
    #[must_use]
    pub fn new(block: u64) -> Self {
        Self {
            block: block.max(1),
            sealed: Vec::new(),
            first_seq: 1,
            start: 0,
            prev: GENESIS,
            start_envelope: None,
            ids: BTreeSet::new(),
            envelope: None,
            last_seq: 0,
            last: GENESIS,
            broken: false,
        }
    }

    /// The pass verified `line`, which ends at `head`.
    pub fn visit(&mut self, line: &SessionLine, head: &ChainHead) {
        let Some(hash) = unhex(&head.hash).filter(|_| head.seq == self.last_seq + 1) else {
            self.broken = true;
            return;
        };
        match &line.rec {
            SessionRec::Opened(o) => self.envelope = Some(EnvMark::of(&o.envelope)),
            SessionRec::Resigned(r) => self.envelope = Some(EnvMark::of(&r.envelope)),
            SessionRec::Call(c) => {
                self.ids.insert(key(c.decision.call));
            }
            SessionRec::Outcome(o) => {
                self.ids.insert(key(o.call));
            }
            SessionRec::Executed(e) => {
                self.ids.insert(key(e.call));
            }
            _ => {}
        }
        self.last_seq = head.seq;
        self.last = hash;
        if head.seq + 1 - self.first_seq >= self.block {
            let ids: Vec<Key> = std::mem::take(&mut self.ids).into_iter().collect();
            self.sealed.push((
                Block {
                    first_seq: self.first_seq,
                    start: self.start,
                    prev: self.prev,
                    end: head.offset,
                    last: hash,
                    envelope: self.start_envelope.take(),
                    ids: sha(&ids.concat()),
                },
                ids,
            ));
            self.first_seq = head.seq + 1;
            self.start = head.offset;
            self.prev = hash;
            self.start_envelope.clone_from(&self.envelope);
        }
    }

    /// The index the pass built; `None` when it did not feed it a whole
    /// chain.
    #[must_use]
    pub fn index(&self) -> Option<CallIndex> {
        if self.broken || self.last_seq == 0 {
            return None;
        }
        Some(CallIndex {
            block: self.block,
            sealed: self.sealed.iter().map(|(b, _)| b.clone()).collect(),
            tail_first_seq: self.first_seq,
            tail_start: self.start,
            tail_prev: self.prev,
            tail_envelope: self.start_envelope.clone(),
            last_seq: self.last_seq,
            last: self.last,
        })
    }

    /// Write each sealed block's ID list to `dir` where the file there is
    /// missing or holds anything else.
    ///
    /// # Errors
    /// I/O writing the files.
    pub fn write(&self, dir: &Path) -> Result<Rewritten, Fault> {
        let mut rewritten = Rewritten::default();
        for (n, (_, ids)) in self.sealed.iter().enumerate() {
            match write_block(dir, n, ids, self.block)? {
                Sidecar::Held => {}
                Sidecar::Missing => rewritten.missing += 1,
                Sidecar::Mismatched => rewritten.mismatched += 1,
            }
        }
        Ok(rewritten)
    }

    /// Each sealed block's sidecar in `dir` against the ID list this pass
    /// built, read only (T03 §4.3.5, the offline check: no anchors in
    /// memory, so the verified log is the reference). A missing file is
    /// counted; one that holds anything else (changed, truncated, not a
    /// whole number of IDs, over a block's size, not a regular file, or
    /// unreadable) is a mismatch. Block files for no sealed block are
    /// listed apart (`beyond`): the caller judges them only if the log has
    /// not grown since this pass (a block may have sealed meanwhile).
    /// Temporaries a crash left (`.tmp`) and other names are not sidecars.
    /// A session with no `calls/` at all never had sidecars (closed before
    /// the call index, release item 18): nothing is counted for it.
    #[must_use]
    pub fn compare(&self, dir: &Path) -> Compared {
        let mut compared = Compared::default();
        let calls = dir.join(CALLS_DIR);
        if self.broken || !fs::symlink_metadata(&calls).is_ok_and(|m| m.is_dir()) {
            return compared;
        }
        let found = |bytes: &[u8]| {
            bytes
                .len()
                .is_multiple_of(16)
                .then_some(bytes.len() as u64 / 16)
        };
        for (n, (_, ids)) in self.sealed.iter().enumerate() {
            let want: Vec<u8> = ids.iter().flatten().copied().collect();
            let mismatch = |found| SidecarMismatch {
                block: n as u64,
                expected: ids.len() as u64,
                found,
            };
            match read_sidecar(&block_file(dir, n), self.block) {
                Ok(Some(have)) if have == want => {}
                Ok(Some(have)) => compared.mismatched.push(mismatch(found(&have))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => compared.missing += 1,
                // Over a block's size, not a regular file, or unreadable.
                Ok(None) | Err(_) => compared.mismatched.push(mismatch(None)),
            }
        }
        if let Ok(entries) = fs::read_dir(&calls) {
            let mut beyond: Vec<usize> = entries
                .filter_map(Result::ok)
                .filter_map(|e| block_number(&e.file_name().to_string_lossy()))
                .filter(|n| *n >= self.sealed.len())
                .collect();
            beyond.sort_unstable();
            for n in beyond {
                let found = read_sidecar(&block_file(dir, n), self.block)
                    .ok()
                    .flatten()
                    .and_then(|have| found(&have));
                compared.beyond.push(SidecarMismatch {
                    block: n as u64,
                    expected: 0,
                    found,
                });
            }
        }
        compared
    }

    /// [`Self::write`], then [`Self::index`].
    ///
    /// # Errors
    /// I/O writing the files.
    pub fn finish(self, dir: Option<&Path>) -> Result<(Option<CallIndex>, Rewritten), Fault> {
        let Some(index) = self.index() else {
            return Ok((None, Rewritten::default()));
        };
        let rewritten = match dir {
            Some(dir) => self.write(dir)?,
            None => Rewritten::default(),
        };
        Ok((Some(index), rewritten))
    }
}

/// The block number of a sidecar file's name (`NNNNNN.idx`), if it is one.
fn block_number(name: &str) -> Option<usize> {
    let digits = name.strip_suffix(".idx")?;
    (digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}

/// What [`Builder::compare`] found in a session's sidecars.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Compared {
    /// Sealed blocks with no sidecar.
    pub missing: u64,
    pub mismatched: Vec<SidecarMismatch>,
    /// Block files for no sealed block of this pass: a mismatch only if the
    /// log has not grown since (judged by the caller).
    pub beyond: Vec<SidecarMismatch>,
}

/// A sidecar that does not hold what the verified log yields for its
/// block: counts only, never the IDs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SidecarMismatch {
    /// The block (0-based; the file `calls/<block>.idx`).
    pub block: u64,
    /// Call IDs the log yields for the block (0 for a file of no sealed
    /// block).
    pub expected: u64,
    /// Call IDs the file holds; `None` when they cannot be counted: the
    /// file is not a whole number of 16-byte IDs, is larger than a block's
    /// list can be, is not a regular file (a link, a FIFO), or cannot be
    /// read.
    pub found: Option<u64>,
}

/// What [`Builder::write`] rewrote: sidecar blocks that were missing (a
/// crash may leave that) and blocks that held anything else (tampering or
/// disk damage, audited as `session.index_rebuilt`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rewritten {
    pub missing: usize,
    pub mismatched: usize,
}

/// The in-memory index a session state carries ([`super::SessionState`]):
/// never serialized, so a checkpoint never brings one back, and equal to
/// any other (it is a cache of the log, not part of the session's state).
#[derive(Debug, Clone, Default)]
pub struct CallIndexCell(Option<Box<CallIndex>>);

impl PartialEq for CallIndexCell {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for CallIndexCell {}

impl CallIndexCell {
    #[must_use]
    pub fn get(&self) -> Option<&CallIndex> {
        self.0.as_deref()
    }

    pub fn get_mut(&mut self) -> Option<&mut CallIndex> {
        self.0.as_deref_mut()
    }

    pub fn set(&mut self, index: Option<CallIndex>) {
        self.0 = index.map(Box::new);
    }

    pub fn clear(&mut self) {
        self.0 = None;
    }
}
