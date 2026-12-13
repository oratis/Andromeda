//! A session's state, folded from its log (T03 §4.3.3). The log is the
//! authority; this state and the checkpoint that saves it are a cache.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use andromeda_core::{
    ApprovalId, CallId, CapabilityId, Decision, Effect, Envelope, EnvelopeId, GenerationId,
    PermissionMode, Principal, Resource, SessionId, SessionOrigin, TaintState, Usage,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::record::{
    AuthorizedExec, CallRec, CloseReason, ExecutedRec, OpenedRec, OutcomeRec, ResignReason,
    SessionLine, SessionRec,
};

/// How many calls a session keeps in memory for replay and `GET`.
pub const RECENT_CALLS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallEntry {
    pub tool: String,
    pub request_digest: String,
    pub decision: Decision,
    pub at: DateTime<Utc>,
    pub outcome: Option<OutcomeRec>,
    pub execute: Option<AuthorizedExec>,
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

impl CallEntry {
    /// The entry of a `call` record folded in at `at` under `envelope`.
    #[must_use]
    pub fn decided(call: &CallRec, at: DateTime<Utc>, envelope: &Envelope) -> Self {
        Self {
            tool: call.tool.clone(),
            request_digest: call.request_digest.clone(),
            decision: call.decision.clone(),
            at,
            outcome: None,
            execute: call.execute.clone(),
            generation: envelope.generation,
            posture_digest: envelope.posture_digest.clone(),
            envelope: Some(envelope.id),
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
}

/// The most recent calls, oldest first; a call decided again (an `Ask`
/// later allowed) moves to the end. The calls that left the window are
/// remembered by ID only (`older`): their records are in the log, where
/// the cold path reads them (T03 §4.7.2); any other ID is a call the
/// session never had, known without reading anything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecentCalls {
    order: VecDeque<CallId>,
    entries: BTreeMap<CallId, CallEntry>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    older: BTreeSet<CallId>,
}

impl RecentCalls {
    #[must_use]
    pub fn get(&self, call: CallId) -> Option<&CallEntry> {
        self.entries.get(&call)
    }

    /// `call` left the window: its entry is only in the log.
    #[must_use]
    pub fn is_older(&self, call: CallId) -> bool {
        self.older.contains(&call)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The newest `n` calls, newest first.
    pub fn newest(&self, n: usize) -> impl Iterator<Item = &CallEntry> {
        self.order
            .iter()
            .rev()
            .take(n)
            .filter_map(|c| self.entries.get(c))
    }

    fn put(&mut self, call: CallId, entry: CallEntry) {
        if self.entries.insert(call, entry).is_some() {
            self.order.retain(|c| *c != call);
        }
        // An older call decided again is back in the window.
        self.older.remove(&call);
        self.order.push_back(call);
        while self.order.len() > RECENT_CALLS {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
                self.older.insert(old);
            }
        }
    }

    fn set_outcome(&mut self, outcome: &OutcomeRec) {
        if let Some(entry) = self.entries.get_mut(&outcome.call) {
            entry.outcome = Some(outcome.clone());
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
        match &line.rec {
            SessionRec::Call(c) if c.decision.call == self.call => {
                self.entry = Some(CallEntry::decided(c, line.ts, &state.envelope));
            }
            SessionRec::Outcome(o) if o.call == self.call => {
                if let Some(entry) = &mut self.entry {
                    entry.outcome = Some((**o).clone());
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
            recent: RecentCalls::default(),
            calls_total: 0,
            replaced_for_grants: BTreeSet::new(),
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
        self.seq = line.seq;
        self.active_at = self.active_at.max(line.ts);
        Ok(())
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
