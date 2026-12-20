//! A session's state, folded from its log (T03 §4.3.3). The log is the
//! authority; this state and the checkpoint that saves it are a cache.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use andromeda_core::{
    ApprovalId, CallId, CapabilityId, Decision, Effect, Envelope, EnvelopeId, GenerationId,
    PermissionMode, Principal, Resource, SessionId, SessionOrigin, TaintState, Usage,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::record::{
    AuthorizedExec, CallRec, CloseReason, ExecutedRec, OpenedRec, OutcomeRec, ResignReason,
    SessionLine, SessionRec,
};
use super::service::EXEC_OUTCOME_GRACE_SECONDS;

/// How many of its newest calls a session keeps whole in memory, for
/// replay, outcomes, executions and `GET` (T03 §4.7.2): at least `GET`'s
/// default of 20. An older call is read back from the log
/// (`SessionDirs::find_call`, `SessionDirs::find_newest`), so this is a
/// cache: a smaller window costs time on old lookups, never an answer.
pub const RECENT_CALLS: usize = 32;

/// Older calls a session still keeps whole past [`RECENT_CALLS`] while it
/// needs them (`CallEntry::pin`): an execution started and not reported,
/// an approval's grants not yet in the envelope. Past this many, executions
/// in flight are kept before owed grants, newest first within each, and
/// the rest leave the window like any call (T03 §4.7.2).
pub const PINNED_CALLS: usize = 8;

/// The calls [`OlderCalls`] is sized for: the largest `uses` budget of the
/// factory templates (T02 §4.3). Past it the filter still never misses a
/// call; only its false positives (each one log read) grow more frequent.
pub const OLDER_CAPACITY: u64 = 20_000;
/// m = -n ln p / ln²2 bits and k = (m / n) ln 2 hashes for p = 0.1 % at
/// `OLDER_CAPACITY`: 287 552 bits (35.1 KiB), 10 hashes.
const OLDER_WORDS: usize = 4_493;
const OLDER_HASHES: u64 = 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallEntry {
    pub tool: String,
    pub request_digest: String,
    /// The harness's `input_digest` (the hook's digest of the tool input),
    /// as its 32 bytes: an outcome reported by `match` finds its call by it
    /// (T03 §4.8). Hex in a checkpoint; absent in one written before it
    /// was kept.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "digest_hex")]
    pub input_digest: Option<[u8; 32]>,
    pub decision: Decision,
    pub at: DateTime<Utc>,
    /// Boxed, as `execute`: most entries have neither, and each is larger
    /// than the rest of the entry (T03-17).
    pub outcome: Option<Box<OutcomeRec>>,
    pub execute: Option<Box<AuthorizedExec>>,
    /// The envelope the call was decided under.
    pub generation: GenerationId,
    pub posture_digest: String,
    /// Its ID (none in a checkpoint written before T03-16 recorded it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<EnvelopeId>,
    /// The execution that ran this call's `Execute`, once started.
    pub consumed_by: Option<String>,
    /// When that execution started (the `executed` record's time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_at: Option<DateTime<Utc>>,
    /// The approval that allowed the call, and what it gave for the rest of
    /// the session (the `call` record's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_approval: Option<ApprovalId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_grants: Vec<Resource>,
}

/// A hook's input digest (64 hex digits) as its 32 bytes; `None` for
/// anything else.
#[must_use]
pub fn input_digest(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    andromeda_core::encoding::hex::decode(hex)
        .ok()?
        .try_into()
        .ok()
}

/// `CallEntry::input_digest` in a checkpoint: lowercase hex.
mod digest_hex {
    use serde::{Deserialize as _, Deserializer, Serializer};

    #[allow(clippy::ref_option)] // serde's `with` passes the field by reference
    pub fn serialize<S: Serializer>(digest: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match digest {
            Some(bytes) => s.serialize_str(&andromeda_core::encoding::hex::encode(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        match Option::<String>::deserialize(d)? {
            None => Ok(None),
            Some(hex) => super::input_digest(&hex)
                .map(Some)
                .ok_or_else(|| serde::de::Error::custom("input_digest: not 64 hex digits")),
        }
    }
}

impl CallEntry {
    /// The entry of a `call` record folded in at `at` under `envelope`.
    #[must_use]
    pub fn decided(call: &CallRec, at: DateTime<Utc>, envelope: &Envelope) -> Self {
        Self::decided_under(
            call,
            at,
            envelope.id,
            envelope.generation,
            &envelope.posture_digest,
        )
    }

    /// The same from what it takes of the envelope in force: its ID,
    /// generation and posture digest (the call index's `EnvMark`).
    #[must_use]
    pub fn decided_under(
        call: &CallRec,
        at: DateTime<Utc>,
        envelope: EnvelopeId,
        generation: GenerationId,
        posture_digest: &str,
    ) -> Self {
        Self {
            tool: call.tool.clone(),
            request_digest: call.request_digest.clone(),
            input_digest: input_digest(&call.input_digest),
            decision: call.decision.clone(),
            at,
            outcome: None,
            execute: call.execute.clone().map(Box::new),
            generation,
            posture_digest: posture_digest.to_owned(),
            envelope: Some(envelope),
            consumed_by: None,
            executed_at: None,
            used_approval: call.used_approval,
            session_grants: call.session_grants.clone(),
        }
    }

    /// An `executed` record for this call, at `at`.
    fn executed(&mut self, executed: &ExecutedRec, at: DateTime<Utc>) -> Result<(), String> {
        if self.decision.effect != Effect::Allow || self.execute.is_none() {
            return Err("`executed` for a call that may not run".into());
        }
        if self.consumed_by.is_some() {
            return Err("a call executed twice".into());
        }
        self.consumed_by = Some(executed.exec.clone());
        self.executed_at = Some(at);
        Ok(())
    }

    /// Why the session still needs this entry in memory at `ts` under
    /// `envelope`, whatever its age: an execution started and not reported
    /// within its wall time and [`EXEC_OUTCOME_GRACE_SECONDS`] (work in
    /// flight, which keeps a subagent session from its idle close), or an
    /// approval's grants for the rest of the session that `envelope` does
    /// not hold yet (owed, T03-16). `None` when it does not.
    #[must_use]
    pub fn pin(&self, ts: DateTime<Utc>, envelope: &Envelope) -> Option<Pin> {
        let in_flight =
            self.consumed_by.is_some() && self.outcome.is_none() && ts < self.in_flight_until();
        let owed = self.decision.effect == Effect::Allow
            && !self.session_grants.is_empty()
            && self.used_approval.is_some_and(|a| !holds(envelope, a));
        if in_flight {
            Some(Pin::InFlight)
        } else if owed {
            Some(Pin::Owed)
        } else {
            None
        }
    }

    /// Until when a started execution counts as work in flight.
    #[must_use]
    pub fn in_flight_until(&self) -> DateTime<Utc> {
        let wall = self
            .decision
            .constraints
            .as_ref()
            .map_or(0, |k| i64::from(k.limits.wall_seconds));
        self.executed_at.unwrap_or(self.at)
            + chrono::TimeDelta::seconds(wall + EXEC_OUTCOME_GRACE_SECONDS)
    }
}

/// Why an older call stays in memory ([`CallEntry::pin`]), in the order
/// [`PINNED_CALLS`] keeps them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    /// An execution started and not reported: dropped, its subagent could
    /// be closed idle while it runs.
    InFlight,
    /// An approval's grants not yet in the envelope: dropped, they are not
    /// added, and the person is asked again (fails closed).
    Owed,
}

/// `env` holds grants from `approval`.
#[must_use]
pub fn holds(env: &Envelope, approval: ApprovalId) -> bool {
    env.grants
        .iter()
        .any(|g| matches!(g.source, andromeda_core::GrantSource::Approval { approval: a } if a == approval))
}

/// The calls that left a session's window (T03 §4.7.2), as a Bloom
/// filter of fixed size: bounded whatever the number of calls. It never
/// misses a call put in, so a call it does not hold is one the session
/// never had, known without reading anything; a call it holds is read
/// from the log, which finds nothing for a false positive (at most 0.1 %
/// up to [`OLDER_CAPACITY`] calls). Hashed with SHA-256 under the
/// session's own key (`OpenedRec::call_key`), which only the kernel's log
/// holds, so a harness cannot choose call IDs that collide in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OlderCalls {
    key: [u8; 16],
    /// Empty until the first call leaves the window.
    bits: Vec<u64>,
    /// Calls put in.
    count: u64,
}

impl OlderCalls {
    fn keyed(key: [u8; 16]) -> Self {
        Self {
            key,
            ..Self::default()
        }
    }

    fn positions(&self, call: CallId) -> impl Iterator<Item = usize> + use<> {
        use std::io::Write as _;
        let mut text = [0_u8; 36];
        // A v4 UUID is 36 characters: the write cannot fail.
        let _ = write!(&mut text[..], "{call}");
        let digest = Sha256::new()
            .chain_update(b"andromeda.older-calls.v1\n")
            .chain_update(self.key)
            .chain_update(text)
            .finalize();
        let word = |at: usize| {
            let mut bytes = [0_u8; 8];
            bytes.copy_from_slice(&digest[at..at + 8]);
            u64::from_le_bytes(bytes)
        };
        // Double hashing (Kirsch and Mitzenmacher): h1 + i h2.
        let (h1, h2) = (word(0), word(8) | 1);
        let bits = OLDER_WORDS as u64 * 64;
        (0..OLDER_HASHES)
            .map(move |i| usize::try_from(h1.wrapping_add(i.wrapping_mul(h2)) % bits).unwrap_or(0))
    }

    fn insert(&mut self, call: CallId) {
        if self.bits.is_empty() {
            self.bits = vec![0; OLDER_WORDS];
        }
        for at in self.positions(call) {
            self.bits[at / 64] |= 1 << (at % 64);
        }
        self.count += 1;
    }

    fn may_contain(&self, call: CallId) -> bool {
        !self.bits.is_empty()
            && self
                .positions(call)
                .all(|at| self.bits[at / 64] & (1 << (at % 64)) != 0)
    }
}

/// The checkpoint form: the key always, the bits once there are any.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OlderWire {
    key: String,
    count: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    bits: String,
}

impl Serialize for OlderCalls {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let bytes: Vec<u8> = self.bits.iter().flat_map(|w| w.to_le_bytes()).collect();
        OlderWire {
            key: andromeda_core::encoding::hex::encode(&self.key),
            count: self.count,
            bits: andromeda_core::encoding::hex::encode(&bytes),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for OlderCalls {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let wire = OlderWire::deserialize(d)?;
        let key: [u8; 16] = unhex(&wire.key)
            .and_then(|k| k.try_into().ok())
            .ok_or_else(|| D::Error::custom("older-calls key: 32 hex characters"))?;
        let bytes = unhex(&wire.bits).ok_or_else(|| D::Error::custom("older-calls bits"))?;
        if !(bytes.is_empty() || bytes.len() == OLDER_WORDS * 8)
            || bytes.is_empty() != (wire.count == 0)
        {
            return Err(D::Error::custom("older-calls bits do not match the filter"));
        }
        let bits = bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .collect();
        Ok(Self {
            key,
            bits,
            count: wire.count,
        })
    }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    andromeda_core::encoding::hex::decode(text).ok()
}

/// The key of a session's [`OlderCalls`]: its `opened` record's, or, for
/// a log written before there was one, one derived from the session ID.
///
/// # Errors
/// A `call_key` that is not 16 bytes of hex.
fn call_key(rec: &OpenedRec) -> Result<[u8; 16], String> {
    if let Some(text) = &rec.call_key {
        return unhex(text)
            .and_then(|k| k.try_into().ok())
            .ok_or_else(|| "the call key is not 32 hex characters".into());
    }
    let digest = Sha256::new()
        .chain_update(b"andromeda.older-calls.unkeyed\n")
        .chain_update(rec.session.to_string())
        .finalize();
    let mut key = [0_u8; 16];
    key.copy_from_slice(&digest[..16]);
    Ok(key)
}

/// The most recent calls, oldest first; a call decided again (an `Ask`
/// later allowed) moves to the end. After each record the window keeps
/// the newest [`RECENT_CALLS`] and up to [`PINNED_CALLS`] older ones still
/// pinned; the calls that leave it are held in `older`, a filter that
/// never misses one: their records are in the log, where the cold path
/// reads them (T03 §4.7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecentCalls {
    order: VecDeque<CallId>,
    /// Boxed: a B-tree node holds 11 values, used or not (T03-17).
    entries: BTreeMap<CallId, Box<CallEntry>>,
    /// Required: a checkpoint from before it (or with #367's set of IDs)
    /// does not parse, and the session is replayed from its log.
    older: OlderCalls,
    /// The newest calls kept: [`RECENT_CALLS`], more only in a fold that
    /// reads a log for `GET` (`SessionDirs::find_newest`).
    #[serde(skip, default = "window")]
    keep: usize,
}

fn window() -> usize {
    RECENT_CALLS
}

impl Default for RecentCalls {
    fn default() -> Self {
        Self {
            order: VecDeque::new(),
            entries: BTreeMap::new(),
            older: OlderCalls::default(),
            keep: RECENT_CALLS,
        }
    }
}

impl RecentCalls {
    #[must_use]
    pub fn get(&self, call: CallId) -> Option<&CallEntry> {
        self.entries.get(&call).map(AsRef::as_ref)
    }

    /// `call` may have left the window: true for every call that did (its
    /// entry is then only in the log), and for a rare call the session
    /// never had. False means the session never had `call` or holds it in
    /// the window.
    #[must_use]
    pub fn may_be_older(&self, call: CallId) -> bool {
        self.older.may_contain(call)
    }

    /// Calls that left the window so far.
    #[must_use]
    pub fn older_count(&self) -> u64 {
        self.older.count
    }

    /// The filter's bit array: none until the first call leaves the window,
    /// then a fixed 35.1 KiB however many follow.
    #[must_use]
    pub fn older_bytes(&self) -> usize {
        self.older.bits.len() * 8
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The newest `n` calls in memory, newest first: the session's newest
    /// `n` calls when `n` is at most [`RECENT_CALLS`] or no call has left
    /// the window (otherwise pinned older calls follow the newest ones).
    pub fn newest(&self, n: usize) -> impl Iterator<Item = &CallEntry> {
        self.order
            .iter()
            .rev()
            .take(n)
            .filter_map(|c| self.entries.get(c).map(AsRef::as_ref))
    }

    /// Every call in memory, newest first: the window and the pinned calls.
    pub fn all(&self) -> impl Iterator<Item = &CallEntry> {
        self.newest(usize::MAX)
    }

    /// The call an outcome reported by `match` is for (T03 §4.8): the
    /// oldest allowed call in memory with this `tool` and `input_digest`
    /// that has no outcome yet, in the order the calls were decided (the
    /// order of the hooks). Only calls in memory are matched.
    #[must_use]
    pub fn oldest_unreported(&self, tool: &str, input_digest: &str) -> Option<CallId> {
        let digest = self::input_digest(input_digest)?;
        self.order.iter().copied().find(|c| {
            self.entries.get(c).is_some_and(|e| {
                e.decision.effect == Effect::Allow
                    && e.outcome.is_none()
                    && e.tool == tool
                    && e.input_digest == Some(digest)
            })
        })
    }

    fn put(&mut self, call: CallId, entry: CallEntry) {
        if self.entries.insert(call, Box::new(entry)).is_some() {
            self.order.retain(|c| *c != call);
        }
        // An older call decided again is back in the window; the filter
        // keeps it too, which only sends a lookup that misses the window to
        // the log.
        self.order.push_back(call);
    }

    /// After each record (at `ts`, under `envelope`): of the calls before
    /// the newest `keep`, keep at most [`PINNED_CALLS`] still pinned,
    /// executions in flight before owed grants and newest first within
    /// each (#398 review); the rest leave for the filter.
    fn trim(&mut self, ts: DateTime<Utc>, envelope: &Envelope) {
        let older = self.order.len().saturating_sub(self.keep);
        let mut stay: Vec<CallId> = Vec::with_capacity(PINNED_CALLS);
        for kind in [Pin::InFlight, Pin::Owed] {
            for call in self.order.range(..older).rev() {
                if stay.len() == PINNED_CALLS {
                    break;
                }
                if self.entries.get(call).and_then(|e| e.pin(ts, envelope)) == Some(kind) {
                    stay.push(*call);
                }
            }
        }
        let mut i = older;
        while i > 0 {
            i -= 1;
            let call = self.order[i];
            if !stay.contains(&call) {
                self.order.remove(i);
                self.entries.remove(&call);
                self.older.insert(call);
            }
        }
    }

    fn set_outcome(&mut self, outcome: &OutcomeRec) {
        if let Some(entry) = self.entries.get_mut(&outcome.call) {
            entry.outcome = Some(Box::new(outcome.clone()));
        }
    }

    /// A call older than the kept calls is not checked here: the cold path
    /// checks it (`CallTrail`), which the service consults before it writes
    /// `executed` for such a call.
    fn set_executed(&mut self, executed: &ExecutedRec, at: DateTime<Utc>) -> Result<(), String> {
        match self.entries.get_mut(&executed.call) {
            Some(entry) => entry.executed(executed, at),
            None => Ok(()),
        }
    }
}

/// One call followed through a whole log (the cold path, T03 §4.7.2): its
/// entry as `SessionState::recent` would hold it if the window kept every
/// call. Feed it each line after the state has folded it in.
#[derive(Debug, Clone)]
pub struct CallTrail {
    call: CallId,
    entry: Option<CallEntry>,
}

impl CallTrail {
    #[must_use]
    pub fn new(call: CallId) -> Self {
        Self { call, entry: None }
    }

    /// Follow `line`, which `state` has just folded in.
    ///
    /// # Errors
    /// An `executed` record the call does not allow (as the fold refuses it).
    pub fn follow(&mut self, state: &SessionState, line: &SessionLine) -> Result<(), String> {
        let env = &state.envelope;
        self.follow_under(env.id, env.generation, &env.posture_digest, line)
    }

    /// Follow `line` under the envelope in force given by its ID,
    /// generation and posture digest (the call index reads only the blocks
    /// that name the call, and knows the envelope at each block's start).
    ///
    /// # Errors
    /// As [`Self::follow`].
    pub fn follow_under(
        &mut self,
        envelope: EnvelopeId,
        generation: GenerationId,
        posture_digest: &str,
        line: &SessionLine,
    ) -> Result<(), String> {
        match &line.rec {
            SessionRec::Call(c) if c.decision.call == self.call => {
                self.entry = Some(CallEntry::decided_under(
                    c,
                    line.ts,
                    envelope,
                    generation,
                    posture_digest,
                ));
            }
            SessionRec::Outcome(o) if o.call == self.call => {
                if let Some(entry) = &mut self.entry {
                    entry.outcome = Some(o.clone());
                }
            }
            SessionRec::Executed(e) if e.call == self.call => {
                if let Some(entry) = &mut self.entry {
                    entry.executed(e, line.ts)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    #[must_use]
    pub fn into_entry(self) -> Option<CallEntry> {
        self.entry
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosedInfo {
    pub reason: CloseReason,
    pub by: Principal,
    pub at: DateTime<Utc>,
    pub message: Option<String>,
    /// Descendants closed with it (repeated by an idempotent close).
    pub cascade: Vec<SessionId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionState {
    pub id: SessionId,
    /// The seq of the last record folded in. A checkpoint is used only when
    /// its state is at its own `through_seq`, and every later record must
    /// carry the next seq, so a state that lags or runs ahead of its log is
    /// never resumed.
    pub seq: u64,
    pub created_at: DateTime<Utc>,
    /// The time of the last record folded in: what the idle close of
    /// subagent sessions measures (T03 §4.5).
    pub active_at: DateTime<Utc>,
    pub created_by: Principal,
    pub origin: SessionOrigin,
    pub requested_mode: Option<PermissionMode>,
    pub parent: Option<SessionId>,
    /// Filled from the index of the other sessions, not from this log.
    pub children: BTreeSet<SessionId>,
    pub client_ref: Option<String>,
    /// The closed Web session this one continues (T03 §4.8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor: Option<SessionId>,
    pub rules_digest: String,
    pub closed: Option<ClosedInfo>,
    pub envelope: Envelope,
    pub taint: TaintState,
    /// Call counts charged to the session; the ledger adds resource usage.
    pub usage: Usage,
    pub grant_usage: BTreeMap<CapabilityId, Usage>,
    /// What this session confirmed once (T02 §9 item 12).
    pub confirmed: BTreeSet<andromeda_policy::ConfirmKey>,
    pub recent: RecentCalls,
    pub calls_total: u64,
    /// The envelopes replaced by an `approval_grants` re-issue since the
    /// last re-issue for a generation or posture (T03-16): an approval
    /// asked under one of them went stale only because another approval
    /// added the session's grants since (T03 §4.9.2).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub replaced_for_grants: BTreeSet<EnvelopeId>,
    /// The call index (T03 §4.4.6): kernel-held anchors, never written to
    /// a checkpoint and never read from one.
    #[serde(skip)]
    pub calls: super::callindex::CallIndexCell,
}

/// `taint` with its `dropped` count set: `TaintState` only counts drops
/// as sources overflow, so a count carried over is set through its stored
/// form (`{sources, dropped}`), which checks the sources again.
///
/// # Errors
/// Sources that the stored form refuses.
pub fn with_dropped(taint: &TaintState, dropped: u64) -> Result<TaintState, String> {
    serde_json::from_value(serde_json::json!({"sources": taint.sources(), "dropped": dropped}))
        .map_err(|e| e.to_string())
}

/// Everything `from` holds added to `into`: its sources (overflow counts
/// as dropped) and at least its `dropped` count. Taint only grows.
///
/// # Errors
/// A source that `TaintState::record` refuses.
pub fn merge_taint(into: &mut TaintState, from: &TaintState) -> Result<(), String> {
    for source in from.sources() {
        into.record(source.clone()).map_err(|e| e.to_string())?;
    }
    if from.dropped() > into.dropped() {
        *into = with_dropped(into, from.dropped())?;
    }
    Ok(())
}

impl SessionState {
    /// The state after a log's first line, which must be `opened` at seq 1.
    ///
    /// # Errors
    /// Any other first line, or an `opened` record that does not describe
    /// its own envelope's session.
    pub fn first(line: &SessionLine) -> Result<Self, String> {
        let SessionRec::Opened(rec) = &line.rec else {
            return Err("the log does not start with `opened`".into());
        };
        if line.seq != 1 {
            return Err(format!("`opened` has seq {}, not 1", line.seq));
        }
        Self::opened(rec, line.ts)
    }

    /// [`Self::first`] for a line the caller owns: the envelope's grants
    /// move into the state instead of being copied (the session create
    /// path, T03-17).
    ///
    /// # Errors
    /// As [`Self::first`].
    pub fn first_owned(mut line: SessionLine) -> Result<Self, String> {
        let grants = match &mut line.rec {
            SessionRec::Opened(rec) => std::mem::take(&mut rec.envelope.grants),
            _ => Vec::new(),
        };
        let mut state = Self::first(&line)?;
        state.envelope.grants = grants;
        Ok(state)
    }

    fn opened(rec: &OpenedRec, at: DateTime<Utc>) -> Result<Self, String> {
        if rec.envelope.session != rec.session {
            return Err("the envelope belongs to another session".into());
        }
        let mut taint = TaintState::default();
        for source in &rec.inherited_taint {
            taint.record(source.clone()).map_err(|e| e.to_string())?;
        }
        if rec.inherited_dropped > 0 {
            taint = with_dropped(
                &taint,
                taint.dropped().saturating_add(rec.inherited_dropped),
            )?;
        }
        Ok(Self {
            id: rec.session,
            seq: 1,
            created_at: at,
            active_at: at,
            created_by: rec.created_by,
            origin: rec.origin.clone(),
            requested_mode: rec.requested_mode,
            parent: rec.parent,
            children: BTreeSet::new(),
            client_ref: rec.client_ref.clone(),
            predecessor: rec.predecessor,
            rules_digest: rec.rules_digest.clone(),
            closed: None,
            envelope: rec.envelope.clone(),
            taint,
            usage: Usage::default(),
            grant_usage: BTreeMap::new(),
            confirmed: BTreeSet::new(),
            recent: RecentCalls {
                older: OlderCalls::keyed(call_key(rec)?),
                ..RecentCalls::default()
            },
            calls_total: 0,
            replaced_for_grants: BTreeSet::new(),
            calls: super::callindex::CallIndexCell::default(),
        })
    }

    /// Fold the next line in.
    ///
    /// # Errors
    /// A line that is not the next seq, or a record that cannot follow: a
    /// second `opened`, an envelope for another session, or after `closed`
    /// anything but `tainted` and `outcome` (both are accepted for a closed
    /// session, T03 §4.8: a call allowed before the close may finish later).
    pub fn apply(&mut self, line: &SessionLine) -> Result<(), String> {
        if line.seq != self.seq + 1 {
            return Err(format!(
                "seq {} follows seq {}: the state is not at this point of the log",
                line.seq, self.seq
            ));
        }
        self.apply_rec(&line.rec, line.ts)?;
        self.recent.trim(line.ts, &self.envelope);
        self.seq = line.seq;
        self.active_at = self.active_at.max(line.ts);
        Ok(())
    }

    /// Keep the newest `n` calls (at least [`RECENT_CALLS`]) from here on:
    /// for a fold that reads a log to answer `GET ?calls=n`.
    pub fn keep_newest(&mut self, n: usize) {
        self.recent.keep = n.max(RECENT_CALLS);
    }

    fn apply_rec(&mut self, rec: &SessionRec, at: DateTime<Utc>) -> Result<(), String> {
        if self.closed.is_some() && !matches!(rec, SessionRec::Tainted(_) | SessionRec::Outcome(_))
        {
            return Err("only `tainted` and `outcome` may follow `closed`".into());
        }
        match rec {
            SessionRec::Opened(_) => return Err("a second `opened` record".into()),
            SessionRec::Call(call) => self.call(call, at),
            SessionRec::Outcome(outcome) => self.recent.set_outcome(outcome),
            SessionRec::Executed(e) => self.recent.set_executed(e, at)?,
            SessionRec::Tainted(t) => {
                for source in &t.sources {
                    self.taint
                        .record(source.clone())
                        .map_err(|e| e.to_string())?;
                }
            }
            SessionRec::Resigned(r) => {
                if r.envelope.session != self.id {
                    return Err("a re-issued envelope belongs to another session".into());
                }
                for carry in &r.usage_carry {
                    if let Some(usage) = self.grant_usage.remove(&carry.from) {
                        let to = self.grant_usage.entry(carry.to).or_default();
                        *to = to.saturating_add(&usage);
                    }
                }
                match r.reason {
                    ResignReason::ApprovalGrants => {
                        self.replaced_for_grants.insert(self.envelope.id);
                    }
                    ResignReason::Generation | ResignReason::Posture => {
                        self.replaced_for_grants.clear();
                    }
                }
                // A grant's keys move with its usage (a grant carried as it is
                // keeps its ID and its keys); a rule's stay only if the rule
                // is unchanged (T02 `kept_confirm_rules`).
                self.confirmed = std::mem::take(&mut self.confirmed)
                    .into_iter()
                    .filter_map(|mut key| {
                        use andromeda_policy::ConfirmOrigin;
                        match &key.origin {
                            ConfirmOrigin::Grant(from) => {
                                if let Some(c) = r.usage_carry.iter().find(|c| c.from == *from) {
                                    key.origin = ConfirmOrigin::Grant(c.to);
                                }
                                Some(key)
                            }
                            ConfirmOrigin::Rule(id) => r.kept_rules.contains(id).then_some(key),
                        }
                    })
                    .collect();
                self.envelope = r.envelope.clone();
            }
            SessionRec::Closed(c) => {
                self.closed = Some(ClosedInfo {
                    reason: c.reason,
                    by: c.by,
                    at,
                    message: c.message.clone(),
                    cascade: c.cascade.clone(),
                });
            }
        }
        Ok(())
    }

    fn call(&mut self, call: &CallRec, at: DateTime<Utc>) {
        self.calls_total += 1;
        for charge in &call.charges {
            let slot = match charge.grant {
                None => &mut self.usage,
                Some(grant) => self.grant_usage.entry(grant).or_default(),
            };
            *slot = slot.saturating_add(&charge.usage);
        }
        self.confirmed.extend(call.newly_confirmed.iter().cloned());
        self.recent.put(
            call.decision.call,
            CallEntry::decided(call, at, &self.envelope),
        );
    }
}
