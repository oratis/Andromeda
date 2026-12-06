//! The change state machine (T08 §4.6; T08-7 part 1): each change is a
//! record under `kernel/changes/<id>/change.json` that moves through
//! §4.6's states, joined to T02's judgement and to the approval broker's
//! `change` items.
//!
//! - [`ChangeService::submit`] takes a proposal that T08-5 made and T08-6
//!   validated. It records it, rejects it on an error finding, asks T02
//!   ([`ChangeJudge`]), and then approves it, rejects it, or asks a person.
//! - [`ChangeService::sync`] follows the broker. An approved item approves
//!   the change; a refused, expired or cancelled one rejects it.
//! - [`ChangeService::apply`] rehashes the stored content
//!   (`Proposal::content_digest`) and requires it to equal the sealed
//!   digest, the caller's `expected_digest` and the digest the person
//!   approved. Only then does it hand the change to T08-8 ([`Applier`]).
//! - [`ChangeService::withdraw`] and [`ChangeService::supersede`] end a
//!   pending change and cancel its live item.
//! - [`ChangeService::live_objects`] gives the objects T08-15's prune must
//!   keep, and [`ChangeService::retain`] removes finished records after
//!   seven days.
//!
//! Part 2 adds the HTTP endpoints and the daemon wiring. T08-9 adds the
//! verification between `verifying` and `applied`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use andromeda_core::{ApprovalId, ChangeId, GenerationId, SessionId};
use andromeda_harness::change::{Operation, Proposal, Submitter, Validation};
use andromeda_harness::store::Digest;
use andromeda_runtime::sessions::{ApprovalPort as _, PortFuture, Requested};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::approvals::{ApprovalBroker, ChangeApprovalRequest, State as ItemState};

/// The record's file inside `kernel/changes/<id>/` (T08-8 keeps
/// `apply.journal` beside it).
pub const RECORD: &str = "change.json";

/// At most this many changes wait for a person or an apply (T08 §4.12).
pub const MAX_PENDING: usize = 64;

/// Finished changes, and the content they staged, are kept this long
/// (T08 §4.6).
pub const KEEP_FINISHED: TimeDelta = TimeDelta::days(7);

/// T08 §4.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeState {
    Proposed,
    Validated,
    AwaitingApproval,
    Approved,
    Applying,
    Verifying,
    Applied,
    RolledBack,
    Rejected,
    Withdrawn,
    Superseded,
}

impl ChangeState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Validated => "validated",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Approved => "approved",
            Self::Applying => "applying",
            Self::Verifying => "verifying",
            Self::Applied => "applied",
            Self::RolledBack => "rolled_back",
            Self::Rejected => "rejected",
            Self::Withdrawn => "withdrawn",
            Self::Superseded => "superseded",
        }
    }

    /// `applied`, `rolled_back`, `rejected`, `withdrawn`, `superseded`.
    #[must_use]
    pub const fn terminal(self) -> bool {
        matches!(
            self,
            Self::Applied | Self::RolledBack | Self::Rejected | Self::Withdrawn | Self::Superseded
        )
    }

    /// Waiting for a person or an apply: counts toward [`MAX_PENDING`],
    /// and can still be withdrawn or superseded.
    #[must_use]
    pub const fn pending(self) -> bool {
        matches!(
            self,
            Self::Proposed | Self::Validated | Self::AwaitingApproval | Self::Approved
        )
    }

    /// §4.6's arrows. An apply that fails before anything changed (drift
    /// still to scan, an internal error) goes back to `approved` (§4.8
    /// step 3); one whose base is no longer current is `superseded`.
    #[must_use]
    pub fn may_become(self, next: Self) -> bool {
        use ChangeState as S;
        match (self, next) {
            (S::Proposed, S::Validated | S::Rejected)
            | (S::Validated, S::Approved | S::AwaitingApproval | S::Rejected)
            | (S::AwaitingApproval, S::Approved | S::Rejected)
            | (S::Approved, S::Applying)
            | (S::Applying, S::Verifying | S::Approved | S::RolledBack | S::Superseded)
            | (S::Verifying, S::Applied | S::RolledBack) => true,
            (from, S::Withdrawn | S::Superseded) => from.pending(),
            _ => false,
        }
    }
}

/// T02's effect on a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    Ask,
    Deny,
}

/// One reason, as §4.5's `decision.reasons` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reason {
    pub code: String,
    pub message: String,
}

/// §4.5's `decision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeDecision {
    pub effect: Effect,
    pub reasons: Vec<Reason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalId>,
}

/// One change, as stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRecord {
    pub id: ChangeId,
    pub state: ChangeState,
    /// As T08-6 sealed it (before validation, as T08-5 made it).
    pub proposal: Proposal,
    /// §4.5's `validation`.
    pub validation: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<ChangeDecision>,
    /// The proposing session was tainted when T02 judged the change.
    pub tainted: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    /// In a final state: the generation made, or why not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
}

impl ChangeRecord {
    /// Still counts for prune: pending, being applied, or finished less
    /// than [`KEEP_FINISHED`] ago.
    fn live_at(&self, now: DateTime<Utc>) -> bool {
        self.finished_at.is_none_or(|t| now - t < KEEP_FINISHED)
    }
}

/// T02's answer about one change (`Action::HarnessChange`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    pub effect: Effect,
    pub reasons: Vec<Reason>,
    /// The proposing session is tainted (always false for an operator).
    pub tainted: bool,
    /// F04 §5.1 `taint_sources`, shown to the person.
    pub taint_sources: Vec<Value>,
}

/// T02, through the proposer's session envelope: the harness's session
/// with its taint; an operator untainted, a person present (T02 §4.10
/// row 3); the kernel's own changes (drift reverts) as tainted.
pub trait ChangeJudge: Send + Sync + 'static {
    /// # Errors
    /// T02 or the session service is unavailable.
    fn judge<'a>(
        &'a self,
        change: ChangeId,
        proposal: &'a Proposal,
    ) -> PortFuture<'a, Result<Judgement, String>>;
}

/// What T08-8 made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activated {
    pub generation: GenerationId,
    pub previous: GenerationId,
}

/// T08-8 refused or failed; `code` is `ApplyError::code()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyFailure {
    pub code: String,
    pub message: String,
}

/// T08-8's `apply`, under the store lock.
pub trait Applier: Send + Sync + 'static {
    /// # Errors
    /// See [`ApplyFailure`].
    fn apply<'a>(
        &'a self,
        change: ChangeId,
        proposal: &'a Proposal,
        expected: &'a Digest,
        tainted: bool,
        now: DateTime<Utc>,
    ) -> PortFuture<'a, Result<Activated, ApplyFailure>>;
}

/// Why a change operation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChangeError {
    #[error("change {0} not found")]
    NotFound(ChangeId),
    #[error("more than {MAX_PENDING} changes are waiting")]
    TooManyPending,
    #[error("the change is {0}, not approved")]
    ApprovalRequired(&'static str),
    #[error("the change is {0}")]
    Finished(&'static str),
    #[error("the digest does not match the approved change")]
    DigestMismatch,
    #[error("only the proposing session or an operator may withdraw a change")]
    Forbidden,
    #[error("apply failed ({code}): {message}")]
    Apply { code: String, message: String },
    #[error("changes are unavailable: {0}")]
    Unavailable(String),
}

impl ChangeError {
    /// HTTP status and 00 §4.4 code (T08 §4.8, §4.12).
    #[must_use]
    pub fn wire(&self) -> (u16, &str) {
        match self {
            Self::NotFound(_) => (404, "not_found"),
            Self::TooManyPending => (429, "limit_exceeded"),
            Self::ApprovalRequired(_) => (422, "approval_required"),
            Self::Finished(_) => (409, "revision_conflict"),
            Self::DigestMismatch => (409, "approval_digest_mismatch"),
            Self::Forbidden => (403, "forbidden"),
            Self::Apply { code, .. } => match code.as_str() {
                "generation_conflict" | "drift_pending" | "approval_digest_mismatch" => {
                    (409, code.as_str())
                }
                "package_failed" => (422, code.as_str()),
                _ => (500, "internal_error"),
            },
            Self::Unavailable(_) => (503, "storage_unavailable"),
        }
    }
}

/// Who withdraws a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdrawer {
    /// The harness, for its own session's changes.
    Harness(SessionId),
    Operator,
}

fn unavailable(e: impl std::fmt::Display) -> ChangeError {
    ChangeError::Unavailable(e.to_string())
}

/// The records, in memory and on disk.
struct Book {
    dir: PathBuf,
    records: StdMutex<BTreeMap<ChangeId, ChangeRecord>>,
}

impl Book {
    fn records(&self) -> std::sync::MutexGuard<'_, BTreeMap<ChangeId, ChangeRecord>> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Write `rec` (temporary file, fsync, rename, directory fsync), then
    /// take it into memory.
    fn store(&self, rec: ChangeRecord) -> Result<ChangeRecord, ChangeError> {
        let dir = self.dir.join(rec.id.to_string());
        if !dir.is_dir() {
            create_private_dir(&dir).map_err(unavailable)?;
            crate::approvals::sync_dir(&self.dir).map_err(unavailable)?;
        }
        let bytes = serde_json::to_vec_pretty(&rec).map_err(unavailable)?;
        crate::approvals::write_atomic(&dir, RECORD, &bytes).map_err(unavailable)?;
        self.records().insert(rec.id, rec.clone());
        Ok(rec)
    }
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// The change state machine. Cheap to clone.
#[derive(Clone)]
pub struct ChangeService {
    book: Arc<Book>,
    /// One transition at a time (an apply holds it only to enter and to
    /// leave `applying`).
    writes: Arc<tokio::sync::Mutex<()>>,
    broker: ApprovalBroker,
    judge: Arc<dyn ChangeJudge>,
    applier: Arc<dyn Applier>,
}

impl std::fmt::Debug for ChangeService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeService")
            .field("dir", &self.book.dir)
            .finish_non_exhaustive()
    }
}

impl ChangeService {
    /// Load every `kernel/changes/<id>/change.json`. A directory without
    /// one (an apply journal alone) is not a change of ours; an unreadable
    /// record is refused, not skipped: a change must not disappear.
    ///
    /// # Errors
    /// The directory or a record cannot be read.
    pub fn open(
        dir: PathBuf,
        broker: ApprovalBroker,
        judge: Arc<dyn ChangeJudge>,
        applier: Arc<dyn Applier>,
    ) -> Result<Self, String> {
        create_private_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut records = BTreeMap::new();
        for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let path = entry.path().join(RECORD);
            if !path.is_file() {
                continue;
            }
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let rec: ChangeRecord =
                serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            if entry.file_name().to_str() != Some(rec.id.to_string().as_str()) {
                return Err(format!("{} names another change", path.display()));
            }
            records.insert(rec.id, rec);
        }
        Ok(Self {
            book: Arc::new(Book {
                dir,
                records: StdMutex::new(records),
            }),
            writes: Arc::new(tokio::sync::Mutex::new(())),
            broker,
            judge,
            applier,
        })
    }

    #[must_use]
    pub fn get(&self, id: ChangeId) -> Option<ChangeRecord> {
        self.book.records().get(&id).cloned()
    }

    /// Every record, newest first; `state` filters.
    #[must_use]
    pub fn list(&self, state: Option<ChangeState>) -> Vec<ChangeRecord> {
        let mut v: Vec<ChangeRecord> = self
            .book
            .records()
            .values()
            .filter(|r| state.is_none_or(|s| r.state == s))
            .cloned()
            .collect();
        v.sort_by_key(|r| std::cmp::Reverse(r.created_at));
        v
    }

    /// Move `rec` to `next`, checked against §4.6, and store it.
    fn advance(
        &self,
        mut rec: ChangeRecord,
        next: ChangeState,
        now: DateTime<Utc>,
    ) -> Result<ChangeRecord, ChangeError> {
        if !rec.state.may_become(next) {
            return Err(ChangeError::Unavailable(format!(
                "{} cannot become {}",
                rec.state.as_str(),
                next.as_str()
            )));
        }
        rec.state = next;
        rec.updated_at = now;
        if next.terminal() {
            rec.finished_at = Some(now);
        }
        self.book.store(rec)
    }

    /// `POST /v2/changes` after T08-5's `propose` and T08-6's `validate`
    /// (T08 §4.6, §4.7). Returns the record in its state after T02:
    /// `rejected`, `approved` or `awaiting_approval`.
    ///
    /// # Errors
    /// [`ChangeError::TooManyPending`] past [`MAX_PENDING`]; storage, the
    /// broker or T02 unavailable.
    pub async fn submit(
        &self,
        proposal: Proposal,
        validation: &Validation,
        now: DateTime<Utc>,
    ) -> Result<ChangeRecord, ChangeError> {
        let _w = self.writes.lock().await;
        let waiting = self
            .book
            .records()
            .values()
            .filter(|r| r.state.pending())
            .count();
        if waiting >= MAX_PENDING {
            return Err(ChangeError::TooManyPending);
        }
        let id = ChangeId::new();
        let rec = self.book.store(ChangeRecord {
            id,
            state: ChangeState::Proposed,
            validation: serde_json::to_value(validation).map_err(unavailable)?,
            proposal,
            decision: None,
            tainted: false,
            created_at: now,
            updated_at: now,
            finished_at: None,
            result: None,
        })?;
        if let Some(error) = validation.rejection() {
            let mut rec = rec;
            rec.result = Some(json!({"code": error.code, "message": error.message}));
            return self.advance(rec, ChangeState::Rejected, now);
        }
        let mut rec = self.advance(rec, ChangeState::Validated, now)?;
        let judged = match self.judge.judge(id, &rec.proposal).await {
            Ok(j) => j,
            Err(e) => return Err(self.give_up(rec, "policy_unavailable", e, now)),
        };
        rec.tainted = judged.tainted;
        let mut decision = ChangeDecision {
            effect: judged.effect,
            reasons: judged.reasons.clone(),
            approval: None,
        };
        let next = match judged.effect {
            Effect::Allow => ChangeState::Approved,
            Effect::Deny => ChangeState::Rejected,
            Effect::Ask => {
                let asked = match self
                    .broker
                    .request_change(Self::approval_request(&rec, &judged), now)
                    .await
                {
                    Ok(a) => a,
                    Err(e) => return Err(self.give_up(rec, "storage_unavailable", e, now)),
                };
                match asked {
                    Requested::Asked(approval) => {
                        decision.approval = Some(approval);
                        ChangeState::AwaitingApproval
                    }
                    Requested::Refused { code, message } => {
                        decision.reasons.push(Reason {
                            code: code.as_str().to_owned(),
                            message,
                        });
                        ChangeState::Rejected
                    }
                }
            }
        };
        if next == ChangeState::Rejected {
            rec.result = decision
                .reasons
                .last()
                .map(|r| json!({"code": r.code, "message": r.message}));
        }
        rec.decision = Some(decision);
        self.advance(rec, next, now)
    }

    /// T02 or the broker failed while judging: the change is `rejected`
    /// (the proposer submits it again), not left `validated`, where it
    /// would count toward [`MAX_PENDING`] with nothing to move it on.
    fn give_up(
        &self,
        mut rec: ChangeRecord,
        code: &str,
        why: String,
        now: DateTime<Utc>,
    ) -> ChangeError {
        rec.result = Some(json!({"code": code, "message": why}));
        if let Err(e) = self.advance(rec, ChangeState::Rejected, now) {
            tracing::error!(error = %e, "a change T02 could not judge stays validated");
        }
        ChangeError::Unavailable(why)
    }

    /// F04 §5.1's change item: the digest and what the person reads.
    /// `effects` names what does not happen with the change itself (apt at
    /// the next start, T08 §4.7 V11).
    fn approval_request(rec: &ChangeRecord, judged: &Judgement) -> ChangeApprovalRequest {
        let p = &rec.proposal;
        let operations: Vec<Value> = p
            .operations
            .iter()
            .map(|op| match op {
                Operation::Put {
                    domain,
                    path,
                    mode,
                    sha256,
                    size,
                } => json!({"op": "put", "domain": domain, "path": path, "mode": mode,
                            "sha256": sha256, "size": size}),
                Operation::Delete { domain, path } => {
                    json!({"op": "delete", "domain": domain, "path": path})
                }
            })
            .collect();
        let effects: Vec<Value> = rec.validation["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|f| f["code"] == "package_next_start")
            .map(|f| json!({"code": f["code"], "message": f["message"]}))
            .collect();
        ChangeApprovalRequest {
            change: rec.id,
            session: p.session,
            base_generation: p.base_generation,
            title: p.title.clone(),
            digest: p.digest.as_str().to_owned(),
            reason_codes: judged.reasons.iter().map(|r| r.code.clone()).collect(),
            tainted: judged.tainted,
            details: json!({
                "proposer": p.proposer,
                "base_generation": p.base_generation,
                "title": p.title,
                "rationale": p.rationale,
                "classification": p.classification,
                "operations": operations,
                "effects": effects,
                "warnings": rec.validation["findings"],
                "why": judged.reasons,
                "taint_sources": judged.taint_sources,
            }),
        }
    }

    /// Follow the broker (F04 §4.2 step 10): a change awaiting approval
    /// becomes `approved` when its item is approved, `rejected` when it is
    /// refused, expired or cancelled (a closed session). Idempotent; run
    /// after every decision and at start. Returns the changes moved.
    ///
    /// # Errors
    /// A record could not be stored.
    pub async fn sync(&self, now: DateTime<Utc>) -> Result<Vec<ChangeId>, ChangeError> {
        let _w = self.writes.lock().await;
        let waiting: Vec<ChangeRecord> = self
            .book
            .records()
            .values()
            .filter(|r| r.state == ChangeState::AwaitingApproval)
            .cloned()
            .collect();
        let mut moved = Vec::new();
        for mut rec in waiting {
            let Some(approval) = rec.decision.as_ref().and_then(|d| d.approval) else {
                continue;
            };
            let item = self.broker.get(approval);
            let next = match item.as_ref().map(|a| a.state) {
                Some(ItemState::Pending) => continue,
                Some(ItemState::Approved) => ChangeState::Approved,
                Some(state) => {
                    rec.result = Some(json!({"code": "approval_not_granted",
                                             "approval": approval, "state": state.as_str()}));
                    ChangeState::Rejected
                }
                // The item is gone (retention): never approved here.
                None => {
                    rec.result = Some(json!({"code": "approval_not_granted",
                                             "approval": approval, "state": "missing"}));
                    ChangeState::Rejected
                }
            };
            moved.push(self.advance(rec, next, now)?.id);
        }
        Ok(moved)
    }

    /// `POST /v2/changes/{id}/withdraw` (T08 §4.11): by the proposing
    /// session or an operator, while the change is pending; its live item
    /// is cancelled (`change_withdrawn`).
    ///
    /// # Errors
    /// Not found, finished or being applied, not the proposer's, or not
    /// stored.
    pub async fn withdraw(
        &self,
        id: ChangeId,
        by: Withdrawer,
        now: DateTime<Utc>,
    ) -> Result<ChangeRecord, ChangeError> {
        let _w = self.writes.lock().await;
        let rec = self.get(id).ok_or(ChangeError::NotFound(id))?;
        if let Withdrawer::Harness(session) = by
            && (rec.proposal.proposer != Submitter::Harness
                || rec.proposal.session != Some(session))
        {
            return Err(ChangeError::Forbidden);
        }
        if !rec.state.pending() {
            return Err(ChangeError::Finished(rec.state.as_str()));
        }
        self.broker
            .cancel_change(id, "change_withdrawn", now)
            .await
            .map_err(ChangeError::Unavailable)?;
        self.advance(rec, ChangeState::Withdrawn, now)
    }

    /// The current generation is `current`: every pending change on
    /// another base is `superseded` and its live item cancelled
    /// (`change_superseded`, T08 §4.6). Run after every activation.
    ///
    /// # Errors
    /// A record could not be stored or an item cancelled.
    pub async fn supersede(
        &self,
        current: GenerationId,
        now: DateTime<Utc>,
    ) -> Result<Vec<ChangeId>, ChangeError> {
        let _w = self.writes.lock().await;
        self.supersede_locked(current, now).await
    }

    async fn supersede_locked(
        &self,
        current: GenerationId,
        now: DateTime<Utc>,
    ) -> Result<Vec<ChangeId>, ChangeError> {
        let stale: Vec<ChangeRecord> = self
            .book
            .records()
            .values()
            .filter(|r| r.state.pending() && r.proposal.base_generation != current)
            .cloned()
            .collect();
        let mut out = Vec::new();
        for mut rec in stale {
            self.broker
                .cancel_change(rec.id, "change_superseded", now)
                .await
                .map_err(ChangeError::Unavailable)?;
            rec.result = Some(json!({"code": "generation_conflict", "current": current}));
            out.push(self.advance(rec, ChangeState::Superseded, now)?.id);
        }
        Ok(out)
    }

    /// `POST /v2/changes/{id}/apply` (T08 §4.8 step 1, then T08-8).
    ///
    /// The content is rehashed from the stored record
    /// (`Proposal::content_digest`). It must equal the sealed digest, the
    /// caller's `expected_digest`, and, for a change a person approved, the
    /// approved item's digest: approval binds the content, not the id.
    /// The approval is consumed once the new generation is active. T08-9
    /// will verify it between `verifying` and `applied`; until then
    /// `verifying` passes at once.
    ///
    /// # Errors
    /// See [`ChangeError`]; T08-8's failures as [`ChangeError::Apply`].
    pub async fn apply(
        &self,
        id: ChangeId,
        expected_digest: &str,
        now: DateTime<Utc>,
    ) -> Result<ChangeRecord, ChangeError> {
        let (rec, expected) = {
            let _w = self.writes.lock().await;
            let rec = self.get(id).ok_or(ChangeError::NotFound(id))?;
            match rec.state {
                ChangeState::Approved => {}
                s if s.terminal() => return Err(ChangeError::Finished(s.as_str())),
                s => return Err(ChangeError::ApprovalRequired(s.as_str())),
            }
            let content = rec.proposal.content_digest();
            if content != rec.proposal.digest || content.as_str() != expected_digest {
                return Err(ChangeError::DigestMismatch);
            }
            let decision = rec
                .decision
                .as_ref()
                .ok_or(ChangeError::ApprovalRequired("approved without a decision"))?;
            match (decision.effect, decision.approval) {
                (Effect::Allow, None) => {}
                (Effect::Ask, Some(approval)) => {
                    let item = self
                        .broker
                        .get(approval)
                        .ok_or(ChangeError::ApprovalRequired("approved, its item gone"))?;
                    if item.kind != "change"
                        || item.change != Some(id)
                        || item.state != ItemState::Approved
                    {
                        return Err(ChangeError::ApprovalRequired(
                            "approved, not by its own item",
                        ));
                    }
                    if item.digest != content.as_str() {
                        return Err(ChangeError::DigestMismatch);
                    }
                }
                _ => return Err(ChangeError::ApprovalRequired("not approved by T02")),
            }
            (self.advance(rec, ChangeState::Applying, now)?, content)
        };
        let outcome = self
            .applier
            .apply(id, &rec.proposal, &expected, rec.tainted, now)
            .await;
        let _w = self.writes.lock().await;
        // Re-read: nothing else moves an `applying` change, but the record
        // in memory is the one to advance.
        let mut rec = self.get(id).ok_or(ChangeError::NotFound(id))?;
        match outcome {
            Ok(done) => {
                // Bookkeeping only: the change is no longer `approved`,
                // and an item names one change, so it cannot be used again.
                if let Some(approval) = rec.decision.as_ref().and_then(|d| d.approval)
                    && let Err(e) = self.broker.consume(approval).await
                {
                    tracing::warn!(%approval, error = %e, "a used change approval could not be marked consumed");
                }
                rec.result = Some(json!({"generation": done.generation,
                                         "previous": done.previous}));
                let rec = self.advance(rec, ChangeState::Verifying, now)?;
                let rec = self.advance(rec, ChangeState::Applied, now)?;
                self.supersede_locked(done.generation, now).await?;
                Ok(rec)
            }
            Err(failure) => {
                let next = match failure.code.as_str() {
                    "generation_conflict" => ChangeState::Superseded,
                    "package_failed" => ChangeState::RolledBack,
                    _ => ChangeState::Approved,
                };
                if next != ChangeState::Approved {
                    rec.result = Some(json!({"code": failure.code, "message": failure.message}));
                }
                // The state first: a failure to cancel must not leave the
                // change `applying`. A live item of a finished change is
                // inert: `sync` and `apply` look only at changes waiting
                // for it.
                self.advance(rec, next, now)?;
                if next == ChangeState::Superseded
                    && let Err(e) = self
                        .broker
                        .cancel_change(id, "change_superseded", now)
                        .await
                {
                    tracing::warn!(change = %id, error = %e, "a superseded change's item could not be cancelled");
                }
                Err(ChangeError::Apply {
                    code: failure.code,
                    message: failure.message,
                })
            }
        }
    }

    /// The objects staged by changes that still count (pending, being
    /// applied, or finished less than [`KEEP_FINISHED`] ago): T08-15's
    /// `prune` keeps them (T08 §4.4).
    #[must_use]
    pub fn live_objects(&self, now: DateTime<Utc>) -> BTreeSet<Digest> {
        self.book
            .records()
            .values()
            .filter(|r| r.live_at(now))
            .flat_map(|r| r.proposal.operations.iter())
            .filter_map(|op| match op {
                Operation::Put { sha256, .. } => Some(sha256.clone()),
                Operation::Delete { .. } => None,
            })
            .collect()
    }

    /// Remove the records of changes finished more than [`KEEP_FINISHED`]
    /// ago (T08 §4.6). A directory that still holds an apply journal is
    /// kept: the next start's recovery needs it.
    ///
    /// # Errors
    /// A record could not be removed.
    pub async fn retain(&self, now: DateTime<Utc>) -> Result<Vec<ChangeId>, ChangeError> {
        let _w = self.writes.lock().await;
        let old: Vec<ChangeId> = self
            .book
            .records()
            .values()
            .filter(|r| !r.live_at(now))
            .map(|r| r.id)
            .collect();
        let mut gone = Vec::new();
        for id in old {
            let dir = self.book.dir.join(id.to_string());
            if dir.join(andromeda_harness::apply::JOURNAL).exists() {
                continue;
            }
            fs::remove_file(dir.join(RECORD)).map_err(unavailable)?;
            let _ = fs::remove_dir(&dir);
            self.book.records().remove(&id);
            gone.push(id);
        }
        if !gone.is_empty() {
            crate::approvals::sync_dir(&self.book.dir).map_err(unavailable)?;
        }
        Ok(gone)
    }
}
