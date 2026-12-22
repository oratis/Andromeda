//! The change state machine (T08 §4.6; T08-7 part 1): each change is a
//! record under `kernel/changes/<id>/change.json` that moves through
//! §4.6's states, joined to T02's judgement and to the approval broker's
//! `change` items.
//!
//! - [`ChangeService::submit`] takes a proposal that T08-5 made and T08-6
//!   validated, with T08-12's preview of it. It records it, rejects it on
//!   an error finding, asks T02 ([`ChangeJudge`]), and then approves it,
//!   rejects it, or asks a person.
//! - [`ChangeService::sync`] follows the broker. An approved item approves
//!   the change; a refused, expired or cancelled one rejects it, even
//!   after the change was approved. It also rejects what an interrupted
//!   `submit` left behind.
//! - [`ChangeService::apply`] rehashes the stored content
//!   (`Proposal::content_digest`) and requires it to equal the sealed
//!   digest, the caller's `expected_digest` and the digest the person
//!   approved. Only then does it hand the change to T08-8 ([`Applier`]),
//!   as an [`ApprovedChange`] that nothing else can make.
//! - [`ChangeService::withdraw`] and [`ChangeService::supersede`] end a
//!   pending change and cancel its live item.
//! - [`ChangeService::live_objects`] gives the objects T08-15's prune must
//!   keep, and [`ChangeService::retain`] removes finished records after
//!   seven days.
//!
//! Every change is audited (00 §7): `change.proposed` when it is
//! submitted, then one record for its final state: `change.applied`,
//! `change.withdrawn`, or `change.rejected` for `rejected`, `superseded`
//! and `rolled_back` (`data.state` says which). The record is written
//! before the state is stored, and one that cannot be written refuses the
//! move: rather unavailable than unaudited (T04 §4.12). The one exception
//! is an activation, which has happened whatever the log says.
//!
//! Part 2 adds the HTTP endpoints and the daemon wiring. T08-9 adds the
//! verification between `verifying` and `applied`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use andromeda_core::{ApprovalId, ChangeId, GenerationId, Principal, Ring, SessionId};
use andromeda_harness::change::{Operation, Preview, Proposal, Submitter, Validation};
use andromeda_harness::store::Digest;
use andromeda_runtime::sessions::{PortFuture, Requested};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::approvals::{
    ApprovalAudit, ApprovalBroker, AuditEntry, ChangeApprovalRequest, ChangeFollower,
    State as ItemState, Unsynced,
};

/// The record's file inside `kernel/changes/<id>/` (T08-8 keeps
/// `apply.journal` beside it).
pub const RECORD: &str = "change.json";

/// At most this many changes wait for a person or an apply (T08 §4.12).
/// The last of them are not for everyone ([`pending_limit`]).
pub const MAX_PENDING: usize = 64;

/// Of [`MAX_PENDING`], the places only an operator may take: whatever the
/// harness and the kernel have waiting, a person can still change the
/// system.
pub const OPERATOR_PLACES: usize = 8;

/// Of the places left to the others, those only the kernel may take: what
/// a drift revert put back is still proposed while the harness's own
/// changes fill the queue.
pub const KERNEL_PLACES: usize = 8;

/// With this many changes waiting, `by` may not add another (T08 §4.12).
#[must_use]
pub const fn pending_limit(by: Submitter) -> usize {
    match by {
        Submitter::Operator => MAX_PENDING,
        Submitter::System => MAX_PENDING - OPERATOR_PLACES,
        Submitter::Harness => MAX_PENDING - OPERATOR_PLACES - KERNEL_PLACES,
    }
}

/// The content of finished changes that did not take effect (`rejected`,
/// `withdrawn`, `superseded`, `rolled_back`) kept at most: past it a new
/// change is refused (429) before its content is staged (T08 §4.14: a
/// harness looping on refused proposals cannot fill the volume within the
/// keep).
pub const MAX_REFUSED_BYTES: u64 = 256 << 20;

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
            | (S::Approved, S::Applying | S::Rejected)
            | (S::Applying, S::Verifying | S::Approved | S::RolledBack | S::Superseded)
            | (S::Verifying, S::Applied | S::RolledBack) => true,
            (from, S::Withdrawn | S::Superseded) => from.pending(),
            _ => false,
        }
    }
}

/// `applied`, but its generation was never verified (T08-9
/// `verification_unrecovered`, or recovered at start without a result):
/// `result.verified` is `false`.
fn unverified_applied(rec: &ChangeRecord) -> bool {
    rec.state == ChangeState::Applied
        && rec
            .result
            .as_ref()
            .and_then(|r| r.get("verified"))
            .and_then(serde_json::Value::as_bool)
            == Some(false)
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
    /// What the change restarts when activated (T08-12's preview at
    /// submit), so a read need not preview it again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restarts: Option<Vec<String>>,
}

/// The bytes a proposal staged in `objects/`.
fn staged_bytes(p: &Proposal) -> u64 {
    p.operations
        .iter()
        .map(|op| match op {
            Operation::Put { size, .. } => *size,
            Operation::Delete { .. } => 0,
        })
        .sum()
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
    /// `validation` is the T08-6 report the change passed: required, so
    /// what T02 reads from it (V5's `removes_default_route`) is never
    /// judged without it (ADR 0007).
    ///
    /// # Errors
    /// T02 or the session service is unavailable.
    fn judge<'a>(
        &'a self,
        change: ChangeId,
        proposal: &'a Proposal,
        validation: &'a Validation,
    ) -> PortFuture<'a, Result<Judgement, String>>;
}

/// Who asks for an operation on a change (00 §4.3: withdraw and apply are
/// for the harness and an operator).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// The harness, in one of its sessions.
    Harness(SessionId),
    Operator,
}

impl Caller {
    #[must_use]
    pub const fn principal(self) -> Principal {
        match self {
            Self::Harness(_) => Principal::Harness,
            Self::Operator => Principal::Operator,
        }
    }

    #[must_use]
    pub const fn session(self) -> Option<SessionId> {
        match self {
            Self::Harness(session) => Some(session),
            Self::Operator => None,
        }
    }
}

/// A change [`ChangeService::apply`] checked: `approved`, its stored
/// content rehashed to the sealed digest, the caller's `expected_digest`
/// and, when a person was asked, the digest of its own approved and
/// unused item. It is what T08-8's [`Applier`] is handed, and the only way
/// to hand it anything: the fields are private and nothing else makes
/// one, so the seam cannot be given a proposal, digest or taint that
/// these checks did not see (#243 minor 6). It also carries the approval
/// it uses, for `generation.activated`.
///
/// Outside this module it cannot be built:
///
/// ```compile_fail
/// use andromeda_daemon::changes::{ApprovedChange, Caller};
/// use andromeda_harness::change::Proposal;
///
/// fn forge(proposal: Proposal) -> ApprovedChange {
///     ApprovedChange {
///         change: andromeda_core::ChangeId::new(),
///         digest: proposal.digest.clone(),
///         proposal,
///         tainted: false,
///         approval: None,
///         by: Caller::Operator,
///     }
/// }
/// ```
#[derive(Debug)]
pub struct ApprovedChange {
    change: ChangeId,
    proposal: Proposal,
    digest: Digest,
    tainted: bool,
    approval: Option<ApprovalId>,
    by: Caller,
}

impl ApprovedChange {
    #[must_use]
    pub const fn change(&self) -> ChangeId {
        self.change
    }

    /// As stored, and rehashed to [`ApprovedChange::digest`].
    #[must_use]
    pub const fn proposal(&self) -> &Proposal {
        &self.proposal
    }

    /// T08-8's `expected`.
    #[must_use]
    pub const fn digest(&self) -> &Digest {
        &self.digest
    }

    /// The proposing session was tainted when T02 judged the change.
    #[must_use]
    pub const fn tainted(&self) -> bool {
        self.tainted
    }

    /// The person's approval it uses; `None` when T02 allowed it.
    #[must_use]
    pub const fn approval(&self) -> Option<ApprovalId> {
        self.approval
    }

    /// Who asked for the apply.
    #[must_use]
    pub const fn by(&self) -> Caller {
        self.by
    }
}

/// What T08-8 made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activated {
    pub generation: GenerationId,
    pub previous: GenerationId,
}

/// The reason a rejected change records as its `result` (#386 review): the
/// last one whose registered effect is a denial, the code that decided
/// (T02 lists a verdict's other reasons, e.g. `needs_confirmation`, after
/// it); otherwise the last that is not an approval detail
/// (`ReasonCode::detail`, which never decides).
fn deciding(reasons: &[Reason]) -> Option<&Reason> {
    use andromeda_policy::ReasonCode;
    let code = |r: &Reason| ReasonCode::from_code(&r.code);
    reasons
        .iter()
        .rev()
        .find(|r| code(r).is_some_and(|c| c.effect() == andromeda_core::Effect::Deny))
        .or_else(|| {
            reasons
                .iter()
                .rev()
                .find(|r| code(r).is_none_or(|c| !c.detail()))
        })
}

/// T08-8 refused or failed; `code` is `ApplyError::code()`, or one of
/// T08-9's: [`VERIFICATION_FAILED`] (rolled back), [`VERIFICATION_UNRECOVERED`]
/// (current, unverified), or [`APPLY_NOT_WIRED`] and
/// [`COMPONENTS_NOT_READY`] (the kernel cannot apply now: nothing changed,
/// 503 `apply_unavailable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyFailure {
    pub code: String,
    pub message: String,
    /// With [`VERIFICATION_UNRECOVERED`]: the generation T08-8 made
    /// current, which stays current unverified (`activation::settle`'s
    /// `Unrecovered`). `None` otherwise.
    pub activated: Option<Activated>,
}

/// The generation failed T08-9's verification and was rolled back
/// (`activation::Settled::RolledBack`): the change is `rolled_back`.
pub const VERIFICATION_FAILED: &str = "verification_failed";

/// The generation failed its verification and was not rolled back
/// (`activation::Settled::Unrecovered`): it is current, so the change is
/// `applied`, its `result` marked `verified: false` with the failure.
pub const VERIFICATION_UNRECOVERED: &str = "verification_unrecovered";

/// The applier cannot apply the change: there is none ([`Applier::wired`],
/// the slot's [`crate::change_routes::NotWired`]), or not this part of it
/// ([`Applier::unwired_part`], then with `details.part`). An apply answers
/// 503 `apply_unavailable` with this `details.reason`, and the change stays
/// `approved`, untouched. A production build answers it only for a change
/// to `packages.toml` (`part: "packages"`) when its executor service could
/// not open, so there is no package step.
pub const APPLY_NOT_WIRED: &str = "not_wired";

/// The applier is wired but the kernel's parts it reloads are not up yet
/// (before steps 13 and 14): 503 `apply_unavailable` with this
/// `details.reason`, the change `approved`, to retry.
pub const COMPONENTS_NOT_READY: &str = "components_not_ready";

/// The start's verification of the current generation (T04 §4.3 step 8,
/// after steps 13 and 14) is in flight: it holds no journal, so nothing
/// else may activate until it is done (coordinator, 2026-12-14, #467).
/// 409 `generation_conflict` with this `details.reason`; nothing moved, the
/// change stays `approved`, its approval unused, to retry.
pub const START_VERIFICATION_PENDING: &str = "start_verification_pending";

/// An unverified `applied` record's `result.reason` once another activation
/// superseded its generation during the start's verification
/// ([`ChangeService::superseded_at_start`]).
pub const SUPERSEDED_AT_START: &str = "superseded_at_start";

/// What step 8's recovery (#345) found for a change a crash left being
/// applied ([`ChangeService::recovered`]). The variants and fields are
/// #345's `ChangeOutcome`, so mapping it is one `match`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovered {
    /// The switch happened: the generation is current, verified or not.
    Activated {
        generation: GenerationId,
        previous: GenerationId,
        verified: bool,
    },
    /// Its verification failed and is recorded (with or without a
    /// journal): rolled back.
    RolledBack { failures: Vec<String> },
    /// Never switched, and undone (a package run whose journal stays until
    /// the executor undoes it included).
    NotActivated,
}

/// T08-8's `apply`, under the store lock. Part 2's implementation takes
/// everything from the [`ApprovedChange`], and records
/// `generation.activated` (with its approval) before `acknowledge`.
pub trait Applier: Send + Sync + 'static {
    /// Whether this applier can apply at all. One that cannot (the slot's
    /// default before the production applier is put in) is asked before
    /// the change moves: the change stays `approved` and its item unused.
    fn wired(&self) -> bool {
        true
    }

    /// The part of `proposal` this applier cannot apply yet (`"packages"`),
    /// asked like [`Applier::wired`] before the change moves: the change
    /// stays `approved`, untouched, and the apply answers 503
    /// `apply_unavailable` with `details.part` (coordinator, 2026-12-13).
    fn unwired_part(&self, _proposal: &Proposal) -> Option<&'static str> {
        None
    }

    /// # Errors
    /// See [`ApplyFailure`].
    fn apply<'a>(
        &'a self,
        change: &'a ApprovedChange,
        now: DateTime<Utc>,
    ) -> PortFuture<'a, Result<Activated, ApplyFailure>>;

    /// `POST /v2/generations/rollback` for `by` (T08 §4.10): generation
    /// `to`'s content current again as a new generation (T08-11's
    /// `rollback`), recorded and settled as an apply is, answered the
    /// same way. One that cannot (the slot's default) refuses with
    /// [`APPLY_NOT_WIRED`], nothing changed.
    ///
    /// # Errors
    /// See [`ApplyFailure`]; T08-11's own refusals by their codes
    /// (`generation_unknown`, `nothing_to_roll_back`, `recovery_pending`,
    /// …).
    fn roll_back(
        &self,
        to: GenerationId,
        by: Principal,
        now: DateTime<Utc>,
    ) -> PortFuture<'_, Result<Activated, ApplyFailure>> {
        let _ = (to, by, now);
        Box::pin(async {
            Err(ApplyFailure {
                code: APPLY_NOT_WIRED.into(),
                message: "rolling back is not wired in this build".into(),
                activated: None,
            })
        })
    }
}

/// Why a change operation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChangeError {
    #[error("change {0} not found")]
    NotFound(ChangeId),
    /// The proposer's [`pending_limit`].
    #[error("{0} changes are waiting: no new one until some are applied, withdrawn or decided")]
    TooManyPending(usize),
    /// The content kept of changes that did not take effect is at the cap
    /// ([`MAX_REFUSED_BYTES`]).
    #[error(
        "{0} bytes of changes that did not take effect are kept (at most {1}): no new change until they are retained away"
    )]
    TooMuchRefused(u64, u64),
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
    /// The applier cannot apply this part of the change yet
    /// ([`Applier::unwired_part`]): `not_wired` with the part.
    #[error("applying a change to its {0} is not wired in this build: it stays approved")]
    PartNotWired(&'static str),
    /// The kernel's own inputs disagree (an unsealed proposal, a preview
    /// of other content); nothing was recorded.
    #[error("internal error: {0}")]
    Internal(String),
    #[error("changes are unavailable: {0}")]
    Unavailable(String),
}

impl ChangeError {
    /// HTTP status and 00 §4.4 code (T08 §4.8, §4.12).
    #[must_use]
    pub fn wire(&self) -> (u16, &str) {
        match self {
            Self::NotFound(_) => (404, "not_found"),
            Self::TooManyPending(_) | Self::TooMuchRefused(..) => (429, "limit_exceeded"),
            Self::ApprovalRequired(_) => (422, "approval_required"),
            Self::Finished(_) => (409, "revision_conflict"),
            Self::DigestMismatch => (409, "approval_digest_mismatch"),
            Self::Forbidden => (403, "forbidden"),
            Self::Apply { code, .. } => match code.as_str() {
                // `recovery_pending`: another activation's journal is
                // pending (it is settling, or was interrupted); nothing
                // moved, the change stays `approved`, to retry (00 §4.4).
                "generation_conflict"
                | "drift_pending"
                | "recovery_pending"
                | "approval_digest_mismatch" => (409, code.as_str()),
                // Not superseded (no generation moved): a short window at
                // the start, to retry (coordinator, 2026-12-14).
                START_VERIFICATION_PENDING => (409, "generation_conflict"),
                "package_failed" => (422, code.as_str()),
                // The verification failed: rolled back, like a change that
                // does not pass its checks (00 §4.4).
                VERIFICATION_FAILED => (422, "invalid_change"),
                // The kernel cannot apply now (no production applier, its
                // parts not up yet): 503, the change untouched, to retry
                // (00 §4.4; coordinator, 2026-12-12).
                APPLY_NOT_WIRED | COMPONENTS_NOT_READY => (503, "apply_unavailable"),
                _ => (500, "internal_error"),
            },
            Self::PartNotWired(_) => (503, "apply_unavailable"),
            Self::Internal(_) => (500, "internal_error"),
            Self::Unavailable(_) => (503, "storage_unavailable"),
        }
    }
}

fn unavailable(e: impl std::fmt::Display) -> ChangeError {
    ChangeError::Unavailable(e.to_string())
}

/// The audit principal of whoever proposed `p`.
const fn proposer(p: &Proposal) -> Principal {
    match p.proposer {
        Submitter::Harness => Principal::Harness,
        Submitter::Operator => Principal::Operator,
        Submitter::System => Principal::Kernel,
    }
}

/// The most paths a `change.refused` record lists; `paths_count` gives
/// how many the request named (release item 53).
pub const REFUSED_PATHS: usize = 8;

/// The most characters of each path a `change.refused` record lists,
/// counted after escaping; a longer one ends in `…`.
pub const REFUSED_PATH_CHARS: usize = 256;

/// A parsed change request refused before it became a change (T08 §4.5,
/// release item 53): what its `change.refused` record says. No content,
/// and no digest of any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub proposer: Submitter,
    /// The harness's own open session it proposed in; `None` for an
    /// operator, the kernel, or a harness that named no session of its own.
    pub session: Option<SessionId>,
    /// That session's taint; `false` for an operator, `true` for the
    /// kernel's own proposals (they count as tainted, T02 §4.10), `None`
    /// when it is not known (no session of its own, or it could not be read).
    pub tainted: Option<bool>,
    /// The refusal's code (T08 §4.7, 00 §4.4), as a plain string.
    pub code: String,
    /// The ring of the refused path: Ring 0 for `ring0_immutable`.
    pub ring: Option<Ring>,
    /// Every path the request named, `<domain>:<path>`, the refused one first
    /// when the refusal names it; listed escaped and capped.
    pub paths: Vec<String>,
    /// A refused `rollback_to`'s target (it names no paths): the record's
    /// `generation`.
    pub rollback_to: Option<GenerationId>,
}

/// One character as a listed path shows it: a backslash doubled; a
/// control character escaped (`\n`, `\u{1b}`); a character that hides,
/// reorders or breaks the line a person reads it on
/// ([`andromeda_core::text::is_invisible`], shared with the CLI and the
/// harness: bidi controls and marks, zero-width characters, separators,
/// variation selectors, tag characters) as `\u{…}`; anything else as
/// itself.
fn listed_char(c: char) -> String {
    match c {
        '\\' => "\\\\".to_owned(),
        c if c.is_control() => c.escape_default().collect(),
        c if andromeda_core::text::is_invisible(c) => c.escape_unicode().collect(),
        c => c.to_string(),
    }
}

/// A path as a `change.refused` record lists it, each character as
/// [`listed_char`] shows it, at most [`REFUSED_PATH_CHARS`] characters: a
/// longer one is cut between escapes, never inside one, and ends in `…`.
fn listed_path(path: &str) -> String {
    let units: Vec<String> = path.chars().map(listed_char).collect();
    if units.iter().map(|u| u.chars().count()).sum::<usize>() <= REFUSED_PATH_CHARS {
        return units.concat();
    }
    let mut out = String::new();
    let mut used = 0;
    for unit in units {
        let n = unit.chars().count();
        if used + n > REFUSED_PATH_CHARS - 1 {
            break;
        }
        out.push_str(&unit);
        used += n;
    }
    out.push('…');
    out
}

/// `change.refused`: who proposed, in which session, whether it was
/// tainted, the code, the ring of a Ring 0 path, and the paths (at most
/// [`REFUSED_PATHS`], with the true count). Its principal is the
/// proposer's and its session the proposer's own; no call ID reaches
/// `POST /v2/changes`, so it has none.
fn refused_entry(r: &Refusal) -> AuditEntry {
    let principal = match r.proposer {
        Submitter::Harness => Principal::Harness,
        Submitter::Operator => Principal::Operator,
        Submitter::System => Principal::Kernel,
    };
    let paths: Vec<String> = r
        .paths
        .iter()
        .take(REFUSED_PATHS)
        .map(|p| listed_path(p))
        .collect();
    AuditEntry {
        kind: "change.refused",
        principal,
        session: r.session,
        call: None,
        change: None,
        generation: r.rollback_to,
        summary: format!("change refused: {}", listed_path(&r.code)),
        data: json!({
            "proposer": r.proposer,
            "session": r.session,
            "tainted": r.tainted,
            "code": r.code,
            "paths_count": r.paths.len(),
            "ring": r.ring,
            "paths": paths,
        }),
    }
}

fn short(id: ChangeId) -> String {
    id.to_string().chars().take(8).collect()
}

/// `change.proposed`: what was proposed, by whom, and what T08-6 found.
/// The summary is the kernel's (T03 §4.4.1); the title is the harness's
/// words and stays in the record.
fn proposed_entry(rec: &ChangeRecord, validation: &Validation) -> AuditEntry {
    let p = &rec.proposal;
    let n = p.operations.len();
    AuditEntry {
        kind: "change.proposed",
        principal: proposer(p),
        session: p.session,
        call: None,
        change: Some(rec.id),
        generation: None,
        summary: format!(
            "{} proposed: {n} operation{}",
            short(rec.id),
            if n == 1 { "" } else { "s" }
        ),
        data: json!({
            "digest": p.digest,
            "base_generation": p.base_generation,
            "proposer": p.proposer,
            "rollback_to": p.rollback_to,
            "operations": n,
            "classification": p.classification,
            "validation": {
                "ok": validation.ok,
                "codes": validation.findings.iter().map(|f| f.code.as_str()).collect::<Vec<_>>(),
            },
        }),
    }
}

/// The record of a move into a final state. 00 §7 registers four kinds for
/// a change's life (`change.refused` is for a request that never became
/// one), so `superseded` and `rolled_back` are `change.rejected` too, and
/// `data.state` says which. `by` is who asked (a withdrawal, an apply);
/// otherwise the kernel ended the change.
fn final_entry(
    rec: &ChangeRecord,
    from: ChangeState,
    by: Option<Caller>,
    generation: Option<GenerationId>,
) -> AuditEntry {
    let p = &rec.proposal;
    let code = rec
        .result
        .as_ref()
        .and_then(|r| r.get("code"))
        .and_then(Value::as_str);
    let (kind, summary) = match (rec.state, generation, code) {
        (ChangeState::Applied, Some(g), _) => (
            "change.applied",
            format!("{} applied: generation {g}", short(rec.id)),
        ),
        (ChangeState::Applied, None, _) => ("change.applied", format!("{} applied", short(rec.id))),
        (ChangeState::Withdrawn, ..) => {
            ("change.withdrawn", format!("{} withdrawn", short(rec.id)))
        }
        (state, _, Some(code)) => (
            "change.rejected",
            format!("{} {} ({code})", short(rec.id), state.as_str()),
        ),
        (state, _, None) => (
            "change.rejected",
            format!("{} {}", short(rec.id), state.as_str()),
        ),
    };
    let decision = rec.decision.as_ref();
    AuditEntry {
        kind,
        principal: by.map_or(Principal::Kernel, Caller::principal),
        session: by.and_then(Caller::session).or(p.session),
        call: None,
        change: Some(rec.id),
        generation,
        summary: summary.chars().take(200).collect(),
        data: json!({
            "state": rec.state,
            "from": from,
            "digest": p.digest,
            "base_generation": p.base_generation,
            "proposer": p.proposer,
            "session": p.session,
            "effect": decision.map(|d| d.effect),
            "approval": decision.and_then(|d| d.approval),
            "tainted": rec.tainted,
            "result": rec.result,
        }),
    }
}

/// Where a change's item stands, for that change.
enum Grant {
    /// Still waiting for a person.
    Pending,
    /// Approved and not yet used.
    Granted { digest: String },
    /// Refused, expired, cancelled (a closed session), used, or gone:
    /// never again an approval of this change.
    Gone(&'static str),
    /// Not a `change` item of this change.
    Foreign,
}

fn not_granted(approval: ApprovalId, state: &str) -> Value {
    json!({"code": "approval_not_granted", "approval": approval, "state": state})
}

fn session_ended(session: SessionId) -> Value {
    json!({"code": "session_closed", "session": session,
           "message": "the session that proposed it is closed"})
}

/// Whether `by` may add a change to those waiting.
fn room(records: &BTreeMap<ChangeId, ChangeRecord>, by: Submitter) -> Result<(), ChangeError> {
    let waiting = records.values().filter(|r| r.state.pending()).count();
    if waiting >= pending_limit(by) {
        return Err(ChangeError::TooManyPending(waiting));
    }
    Ok(())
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
    /// take it into memory. Placed is stored: once renamed into place the
    /// file is the record, whether or not the directory sync after it
    /// succeeded, so memory follows it, as the broker's items do (#269
    /// minor 5). A failure before the rename leaves both as they were.
    fn store(&self, rec: ChangeRecord) -> Result<ChangeRecord, ChangeError> {
        let dir = self.dir.join(rec.id.to_string());
        if !dir.is_dir() {
            create_private_dir(&dir).map_err(unavailable)?;
            crate::approvals::sync_dir(&self.dir).map_err(unavailable)?;
        }
        let bytes = serde_json::to_vec_pretty(&rec).map_err(unavailable)?;
        if let Err(Unsynced(e)) =
            crate::approvals::place(&dir, RECORD, &bytes).map_err(unavailable)?
        {
            tracing::warn!(change = %rec.id, error = %e, "a change record is in place but not synced");
        }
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
    /// leave `applying`). `submit` holds it throughout, so nothing else
    /// sees its `proposed` and `validated` records.
    writes: Arc<tokio::sync::Mutex<()>>,
    broker: ApprovalBroker,
    audit: Arc<dyn ApprovalAudit>,
    judge: Arc<dyn ChangeJudge>,
    applier: Arc<dyn Applier>,
    /// [`MAX_REFUSED_BYTES`], or a test's.
    refused_cap: u64,
    /// [`ChangeService::with_sessions`].
    is_open: Arc<dyn Fn(SessionId) -> bool + Send + Sync>,
}

impl std::fmt::Debug for ChangeService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeService")
            .field("dir", &self.book.dir)
            .finish_non_exhaustive()
    }
}

/// The broker's [`ChangeFollower`]: each change whose item moved follows
/// it at once (T08 §4.6), and a closed session's allowed changes end with
/// it. What fails is logged; the periodic follow
/// (`change_routes::maintain`) tries again.
impl ChangeFollower for ChangeService {
    fn items_moved(&self, changes: Vec<ChangeId>, now: DateTime<Utc>) -> PortFuture<'_, ()> {
        Box::pin(async move {
            for change in changes {
                if let Err(e) = self.sync_change(change, now).await {
                    tracing::warn!(%change, error = %e, "a change could not follow its item");
                }
            }
        })
    }

    fn session_closed(&self, session: SessionId, now: DateTime<Utc>) -> PortFuture<'_, ()> {
        Box::pin(async move {
            if let Err(e) = self.end_with_session(session, now).await {
                tracing::warn!(%session, error = %e, "a closed session's changes did not all end");
            }
        })
    }
}

impl ChangeService {
    /// Load every `kernel/changes/<id>/change.json`. A directory without
    /// one (an apply journal alone) is not a change of ours; an unreadable
    /// record is refused, not skipped: a change must not disappear.
    /// `change.*` records go to `audit`.
    ///
    /// # Errors
    /// The directory or a record cannot be read.
    pub fn open(
        dir: PathBuf,
        broker: ApprovalBroker,
        audit: Arc<dyn ApprovalAudit>,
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
            audit,
            judge,
            applier,
            refused_cap: MAX_REFUSED_BYTES,
            is_open: Arc::new(|_| true),
        })
    }

    /// Whether a session is open, for the changes T02 allowed: they have no
    /// item a closed session would cancel, so [`Self::sync`] asks. Without
    /// it (a service opened alone) no session counts as closed.
    #[must_use]
    pub fn with_sessions(
        mut self,
        is_open: impl Fn(SessionId) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.is_open = Arc::new(is_open);
        self
    }

    /// The cap of [`ChangeService::admit`] in place of
    /// [`MAX_REFUSED_BYTES`] (tests).
    #[must_use]
    pub fn with_refused_cap(mut self, bytes: u64) -> Self {
        self.refused_cap = bytes;
        self
    }

    /// `change.refused` for a proposal refused before it was recorded
    /// (T08 §4.5, release item 53): written synced, before the refusal is
    /// answered. One per refused request.
    ///
    /// # Errors
    /// [`ChangeError::Unavailable`] when the audit log refuses it: the
    /// answer is then 503, never the refusal.
    pub async fn refused(&self, refusal: &Refusal) -> Result<(), ChangeError> {
        self.audit
            .record(refused_entry(refusal))
            .await
            .map(|_| ())
            .map_err(unavailable)
    }

    /// Whether a new change may be staged now, asked before T08-5 writes
    /// its content (T08 §4.12, §4.14): fewer than its [`pending_limit`]
    /// waiting, and the content kept of finished changes that did not take
    /// effect under the cap. An operator is not held by that cap, and has
    /// places in the queue of their own: a harness that filled either must
    /// not lock the person out of changing the system (#347 review).
    ///
    /// # Errors
    /// [`ChangeError::TooManyPending`], [`ChangeError::TooMuchRefused`].
    pub fn admit(&self, by: Submitter, now: DateTime<Utc>) -> Result<(), ChangeError> {
        let records = self.book.records();
        room(&records, by)?;
        let refused: u64 = records
            .values()
            .filter(|r| r.state.terminal() && r.state != ChangeState::Applied && r.live_at(now))
            .map(|r| staged_bytes(&r.proposal))
            .sum();
        if by != Submitter::Operator && refused >= self.refused_cap {
            return Err(ChangeError::TooMuchRefused(refused, self.refused_cap));
        }
        Ok(())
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

    /// `rec` moved to `next`, checked against §4.6; not stored.
    fn moved(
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
        Ok(rec)
    }

    /// Move `rec` to `next`, a state on the way (no record of its own),
    /// and store it.
    fn advance(
        &self,
        rec: ChangeRecord,
        next: ChangeState,
        now: DateTime<Utc>,
    ) -> Result<ChangeRecord, ChangeError> {
        debug_assert!(!next.terminal(), "{} is audited", next.as_str());
        self.book.store(Self::moved(rec, next, now)?)
    }

    /// Move `rec` (its `result` set) to the final state `next`: its audit
    /// record first, then the file. A record that cannot be written
    /// changes nothing.
    async fn end(
        &self,
        rec: ChangeRecord,
        next: ChangeState,
        by: Option<Caller>,
        now: DateTime<Utc>,
    ) -> Result<ChangeRecord, ChangeError> {
        let from = rec.state;
        let rec = Self::moved(rec, next, now)?;
        self.audit
            .record(final_entry(&rec, from, by, None))
            .await
            .map_err(unavailable)?;
        self.book.store(rec)
    }

    /// `POST /v2/changes` after T08-5's `propose`, T08-6's `validate` and
    /// T08-12's `preview` (T08 §4.6, §4.7). Returns the record in its
    /// state after T02: `rejected`, `approved` or `awaiting_approval`.
    ///
    /// # Errors
    /// [`ChangeError::Internal`] when the proposal is not sealed or the
    /// preview is of other content; [`ChangeError::TooManyPending`] past
    /// the proposer's [`pending_limit`]; storage, the audit log, the broker
    /// or T02 unavailable.
    pub async fn submit(
        &self,
        proposal: Proposal,
        validation: &Validation,
        preview: &Preview,
        now: DateTime<Utc>,
    ) -> Result<ChangeRecord, ChangeError> {
        // The kernel's own inputs, checked before anything is recorded or
        // anyone asked: the digest a person approves is the content's, and
        // the preview they read is of this content.
        if proposal.content_digest() != proposal.digest {
            return Err(ChangeError::Internal("the proposal is not sealed".into()));
        }
        if preview.digest != proposal.digest {
            return Err(ChangeError::Internal(
                "the preview is of other content".into(),
            ));
        }
        let _w = self.writes.lock().await;
        room(&self.book.records(), proposal.proposer)?;
        let id = ChangeId::new();
        let rec = ChangeRecord {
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
            restarts: Some(preview.effects.restarts.clone()),
        };
        self.audit
            .record(proposed_entry(&rec, validation))
            .await
            .map_err(unavailable)?;
        let mut rec = self.book.store(rec)?;
        // `ok` false without an error finding is T08-6 contradicting
        // itself: rejected all the same.
        let rejection = match validation.rejection() {
            Some(f) => Some(json!({"code": f.code, "message": f.message})),
            None if !validation.ok => Some(json!({"code": "validation_failed",
                                                  "message": "the validation did not pass"})),
            None => None,
        };
        if rejection.is_some() {
            rec.result = rejection;
            return self.end(rec, ChangeState::Rejected, None, now).await;
        }
        let mut rec = self.advance(rec, ChangeState::Validated, now)?;
        let judged = match self.judge.judge(id, &rec.proposal, validation).await {
            Ok(j) => j,
            Err(e) => return Err(self.give_up(rec, "policy_unavailable", e, now).await),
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
                    .request_change(Self::approval_request(&rec, &judged, preview), now)
                    .await
                {
                    Ok(a) => a,
                    Err(e) => return Err(self.give_up(rec, "storage_unavailable", e, now).await),
                };
                match asked {
                    Requested::Asked(approval) => {
                        decision.approval = Some(approval);
                        ChangeState::AwaitingApproval
                    }
                    Requested::Refused { code, message } => {
                        // The approval details are for the person who
                        // would approve (T02 §4.5): a request the broker
                        // refused has none, so they leave the reasons as
                        // they do for a denied change.
                        decision.reasons.retain(|r| {
                            r.code != andromeda_policy::ReasonCode::ToolProgramExposed.as_str()
                        });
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
            rec.result =
                deciding(&decision.reasons).map(|r| json!({"code": r.code, "message": r.message}));
            rec.decision = Some(decision);
            return self.end(rec, next, None, now).await;
        }
        rec.decision = Some(decision);
        self.advance(rec, next, now)
    }

    /// T02 or the broker failed while judging: the change is `rejected`
    /// (the proposer submits it again), not left `validated`, where it
    /// would count toward [`MAX_PENDING`] with nothing to move it on. If
    /// even that cannot be recorded, the next [`ChangeService::sync`]
    /// rejects it.
    async fn give_up(
        &self,
        mut rec: ChangeRecord,
        code: &str,
        why: String,
        now: DateTime<Utc>,
    ) -> ChangeError {
        rec.result = Some(json!({"code": code, "message": why}));
        if let Err(e) = self.end(rec, ChangeState::Rejected, None, now).await {
            tracing::error!(error = %e, "a change T02 could not judge stays validated until the next sync");
        }
        ChangeError::Unavailable(why)
    }

    /// F04 §5.1's change item: the digest and what the person reads.
    /// `files`, `effects` and `why` are those of T08 §4.11's preview;
    /// `warnings` are T08-6's findings, among them V11's
    /// `package_next_start` (apt at the next start, not with the change).
    fn approval_request(
        rec: &ChangeRecord,
        judged: &Judgement,
        preview: &Preview,
    ) -> ChangeApprovalRequest {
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
        ChangeApprovalRequest {
            change: rec.id,
            proposer: proposer(p),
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
                "files": preview.files,
                "effects": preview.effects,
                "warnings": rec.validation["findings"],
                "why": judged.reasons,
                "taint_sources": judged.taint_sources,
            }),
        }
    }

    /// Where `change`'s item `approval` stands.
    fn grant(&self, change: ChangeId, approval: ApprovalId) -> Grant {
        let Some(item) = self.broker.get(approval) else {
            // Gone (retention): never approved here.
            return Grant::Gone("missing");
        };
        if item.kind != "change" || item.change != Some(change) {
            return Grant::Foreign;
        }
        match item.state {
            ItemState::Pending => Grant::Pending,
            ItemState::Approved if item.consumed_at.is_none() => Grant::Granted {
                digest: item.digest,
            },
            ItemState::Approved => Grant::Gone("consumed"),
            state => Grant::Gone(state.as_str()),
        }
    }

    /// Follow the broker (F04 §4.2 step 10): a change awaiting approval
    /// becomes `approved` when its item is approved; one awaiting or
    /// approved becomes `rejected` when its item is refused, expired,
    /// cancelled (a closed session cancels approved items not yet used,
    /// F04 §5.2) or gone. A `proposed` or `validated` record is what an
    /// interrupted `submit` left (it holds the write lock throughout, so
    /// nothing else is seen here): it is rejected (`submit_interrupted`)
    /// and an item it made cancelled (`change_rejected`). A change T02
    /// allowed has no item to end it, so it is rejected here once the
    /// session that proposed it is closed (`session_closed`, as an item
    /// would be cancelled) or it waited `[approvals] change_ttl_seconds`
    /// for its apply (`change_expired`): it does not hold its place in the
    /// queue for good. Idempotent; run
    /// at start, every 30 seconds (`change_routes::maintain`) and after
    /// every change request; the broker has one change follow at once when
    /// it decides, cancels or expires its item or closes its session
    /// ([`ChangeFollower`], [`Self::sync_change`]), and `apply` follows
    /// its change before looking at its state. Returns the changes moved.
    ///
    /// # Errors
    /// A record could not be stored or audited, or an item cancelled.
    pub async fn sync(&self, now: DateTime<Utc>) -> Result<Vec<ChangeId>, ChangeError> {
        let _w = self.writes.lock().await;
        let open: Vec<ChangeRecord> = self
            .book
            .records()
            .values()
            .filter(|r| r.state.pending())
            .cloned()
            .collect();
        let mut moved = Vec::new();
        for rec in open {
            let id = rec.id;
            if self.follow_locked(rec, now).await?.1 {
                moved.push(id);
            }
        }
        Ok(moved)
    }

    /// [`Self::sync`] for one change: whether it moved. A change not
    /// pending, or unknown, is left as it is.
    ///
    /// # Errors
    /// As [`Self::sync`].
    pub async fn sync_change(&self, id: ChangeId, now: DateTime<Utc>) -> Result<bool, ChangeError> {
        let _w = self.writes.lock().await;
        match self.get(id) {
            Some(rec) => Ok(self.follow_locked(rec, now).await?.1),
            None => Ok(false),
        }
    }

    /// One record's step of [`Self::sync`], the write lock held: the
    /// record as it now stands, and whether it moved.
    async fn follow_locked(
        &self,
        mut rec: ChangeRecord,
        now: DateTime<Utc>,
    ) -> Result<(ChangeRecord, bool), ChangeError> {
        if !rec.state.pending() {
            return Ok((rec, false));
        }
        let id = rec.id;
        if matches!(rec.state, ChangeState::Proposed | ChangeState::Validated) {
            self.broker
                .cancel_change(id, "change_rejected", now)
                .await
                .map_err(ChangeError::Unavailable)?;
            rec.result = Some(json!({"code": "submit_interrupted"}));
            return Ok((self.end(rec, ChangeState::Rejected, None, now).await?, true));
        }
        // Allowed by T02: no item to follow, only its session and its age.
        let Some(approval) = rec.decision.as_ref().and_then(|d| d.approval) else {
            let closed = rec.proposal.session.filter(|s| !(self.is_open)(*s));
            let expired = now - rec.created_at >= self.broker.change_ttl();
            rec.result = Some(if let Some(session) = closed {
                session_ended(session)
            } else if expired {
                json!({"code": "change_expired",
                       "message": "allowed, but not applied in time: propose it again"})
            } else {
                return Ok((rec, false));
            });
            return Ok((self.end(rec, ChangeState::Rejected, None, now).await?, true));
        };
        let state = match self.grant(id, approval) {
            Grant::Granted { .. } if rec.state == ChangeState::AwaitingApproval => {
                return Ok((self.advance(rec, ChangeState::Approved, now)?, true));
            }
            Grant::Pending | Grant::Granted { .. } => return Ok((rec, false)),
            Grant::Gone(state) => state,
            Grant::Foreign => "foreign",
        };
        rec.result = Some(not_granted(approval, state));
        Ok((self.end(rec, ChangeState::Rejected, None, now).await?, true))
    }

    /// `session` closed: the changes it proposed that T02 allowed, not
    /// applied yet, are rejected (`session_closed`). Those a person was
    /// asked about follow their items.
    async fn end_with_session(
        &self,
        session: SessionId,
        now: DateTime<Utc>,
    ) -> Result<(), ChangeError> {
        let _w = self.writes.lock().await;
        let allowed: Vec<ChangeRecord> = self
            .book
            .records()
            .values()
            .filter(|r| {
                r.state == ChangeState::Approved
                    && r.proposal.session == Some(session)
                    && r.decision.as_ref().is_none_or(|d| d.approval.is_none())
            })
            .cloned()
            .collect();
        for mut rec in allowed {
            rec.result = Some(session_ended(session));
            self.end(rec, ChangeState::Rejected, None, now).await?;
        }
        Ok(())
    }

    /// `POST /v2/changes/{id}/withdraw` (T08 §4.11): by the proposing
    /// session or an operator, while the change is pending; its live item
    /// is cancelled (`change_withdrawn`). `change.withdrawn` names who.
    ///
    /// # Errors
    /// Not found, finished or being applied, not the proposer's, or not
    /// stored or audited.
    pub async fn withdraw(
        &self,
        id: ChangeId,
        by: Caller,
        now: DateTime<Utc>,
    ) -> Result<ChangeRecord, ChangeError> {
        let _w = self.writes.lock().await;
        let rec = self.get(id).ok_or(ChangeError::NotFound(id))?;
        if let Caller::Harness(session) = by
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
        self.end(rec, ChangeState::Withdrawn, Some(by), now).await
    }

    /// The current generation is `current`: every pending change on an
    /// older base can only be refused now (`generation_conflict`), so it is
    /// `superseded` and its live item cancelled (`change_superseded`, T08
    /// §4.6). Run after every activation: a change's own
    /// ([`Self::apply`]), and through `change_routes::follow_generation`
    /// after a rollback and a drift adoption, and periodically.
    ///
    /// Older, not other: every activation makes a new, higher generation,
    /// so a change on a higher base than `current` was proposed after the
    /// caller read it, and is not stale.
    ///
    /// # Errors
    /// A record could not be stored or audited, or an item cancelled.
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
            .filter(|r| r.state.pending() && r.proposal.base_generation < current)
            .cloned()
            .collect();
        let mut out = Vec::new();
        for mut rec in stale {
            self.broker
                .cancel_change(rec.id, "change_superseded", now)
                .await
                .map_err(ChangeError::Unavailable)?;
            rec.result = Some(json!({"code": "generation_conflict", "current": current}));
            out.push(self.end(rec, ChangeState::Superseded, None, now).await?.id);
        }
        Ok(out)
    }

    /// `POST /v2/changes/{id}/apply` (T08 §4.8 step 1, then T08-8).
    ///
    /// The content is rehashed from the stored record
    /// (`Proposal::content_digest`). It must equal the sealed digest, the
    /// caller's `expected_digest`, and, for a change a person approved, the
    /// digest of its own approved, unused item: approval binds the
    /// content, not the id. An item no longer granted (a closed session
    /// cancelled it) rejects the change here. Only then is the change
    /// `applying` and handed to T08-8 as an [`ApprovedChange`].
    ///
    /// Once the new generation is active the change is applied, and this
    /// returns it whatever follows: `change.applied` (naming the approval,
    /// the generation and who applied it), then the approval consumed,
    /// then the record stored, then older changes superseded. A step that
    /// fails there is logged, not returned. T08-9 will verify the
    /// generation between `verifying` and `applied`; until then
    /// `verifying` passes at once.
    ///
    /// # Errors
    /// See [`ChangeError`]; T08-8's failures as [`ChangeError::Apply`].
    pub async fn apply(
        &self,
        id: ChangeId,
        expected_digest: &str,
        by: Caller,
        now: DateTime<Utc>,
    ) -> Result<ChangeRecord, ChangeError> {
        let approved = {
            let _w = self.writes.lock().await;
            let rec = self.get(id).ok_or(ChangeError::NotFound(id))?;
            // As for withdraw (#347 review NOTE): the harness applies only
            // what it proposed, in the session that proposed it; another
            // session would use that session's approval in its own name.
            if let Caller::Harness(session) = by
                && (rec.proposal.proposer != Submitter::Harness
                    || rec.proposal.session != Some(session))
            {
                return Err(ChangeError::Forbidden);
            }
            // Its item first (#409 review): what the broker's follower did
            // not pass on is the change's state before it is looked at: a
            // follow that failed (logged; the periodic one tries again), no
            // follower registered (a service opened alone), and a decision
            // a long-poll waiter saw before the follower moved its change
            // (the broker wakes waiters as it commits, `send_replace`, and
            // tells the follower only once its lock is let go).
            let (rec, _) = self.follow_locked(rec, now).await?;
            match rec.state {
                ChangeState::Approved => {}
                s if s.terminal() => return Err(ChangeError::Finished(s.as_str())),
                s => return Err(ChangeError::ApprovalRequired(s.as_str())),
            }
            let content = rec.proposal.content_digest();
            if content != rec.proposal.digest || content.as_str() != expected_digest {
                return Err(ChangeError::DigestMismatch);
            }
            // Before anything moves (coordinator's guard 1): with no applier
            // the change stays `approved`, its item unused and unexamined.
            if !self.applier.wired() {
                return Err(ChangeError::Apply {
                    code: APPLY_NOT_WIRED.into(),
                    message: "applying a change is not wired in this build: it stays approved"
                        .into(),
                });
            }
            if let Some(part) = self.applier.unwired_part(&rec.proposal) {
                return Err(ChangeError::PartNotWired(part));
            }
            let decision = rec
                .decision
                .as_ref()
                .ok_or(ChangeError::ApprovalRequired("approved without a decision"))?;
            let approval = match (decision.effect, decision.approval) {
                (Effect::Allow, None) => None,
                (Effect::Ask, Some(approval)) => match self.grant(id, approval) {
                    Grant::Granted { digest } if digest == content.as_str() => Some(approval),
                    Grant::Granted { .. } => return Err(ChangeError::DigestMismatch),
                    Grant::Gone(state) => {
                        let mut rec = rec;
                        rec.result = Some(not_granted(approval, state));
                        let rec = self.end(rec, ChangeState::Rejected, None, now).await?;
                        return Err(ChangeError::Finished(rec.state.as_str()));
                    }
                    // Pending: only a record `approved` while its item still
                    // waits, i.e. one changed on disk (`follow_locked` moves
                    // nothing for it). Foreign: `follow_locked` has just
                    // rejected it (an item's kind and change never change),
                    // so this is a second guard, kept.
                    Grant::Pending | Grant::Foreign => {
                        return Err(ChangeError::ApprovalRequired(
                            "approved, not by its own item",
                        ));
                    }
                },
                _ => return Err(ChangeError::ApprovalRequired("not approved by T02")),
            };
            let rec = self.advance(rec, ChangeState::Applying, now)?;
            ApprovedChange {
                change: id,
                digest: content,
                tainted: rec.tainted,
                approval,
                by,
                proposal: rec.proposal,
            }
        };
        let outcome = self.applier.apply(&approved, now).await;
        let _w = self.writes.lock().await;
        // Re-read: nothing else moves an `applying` change, but the record
        // in memory is the one to advance.
        let rec = self.get(id).ok_or(ChangeError::NotFound(id))?;
        match outcome {
            Ok(done) => Ok(self
                .activated(rec, Some(approved.by), approved.approval, &done, None, now)
                .await),
            // Current, but not verified: applied all the same, and said so.
            Err(ApplyFailure {
                code,
                message,
                activated: Some(done),
            }) if code == VERIFICATION_UNRECOVERED => Ok(self
                .activated(
                    rec,
                    Some(approved.by),
                    approved.approval,
                    &done,
                    Some((code, message)),
                    now,
                )
                .await),
            // Unverified without the generation it made current: refused
            // (#347 review NOTE, ADR 0007: an `applied` record without its
            // generation would say less than is known). The change stays
            // `applying`, for step 8's recovery to settle (`recovered`).
            Err(failure) if failure.code == VERIFICATION_UNRECOVERED => {
                tracing::error!(change = %id, "an unverified activation names no generation: the change stays applying");
                Err(ChangeError::Internal(format!(
                    "{VERIFICATION_UNRECOVERED} without the generation it made current: {}",
                    failure.message
                )))
            }
            Err(failure) => Err(self.failed(rec, failure, now).await),
        }
    }

    /// Settle a record a crash left in `applying` (T08 §4.8; step 8's
    /// recovery, #345), from what recovery found. A change the service has
    /// no record of (a rollback's or a drift adoption's journal is listed
    /// too) and one that is not in `applying` or `verifying` are skipped
    /// (logged at debug): `Ok(None)`.
    /// - [`Recovered::Activated`]: as an activation, `applied` (marked
    ///   `verified: false` when not verified), `change.applied` (by the
    ///   kernel), its approval used, older changes superseded;
    /// - [`Recovered::RolledBack`]: `rolled_back` with the failures, its
    ///   approval used; also for an `applied` record marked
    ///   `verified: false` (its generation stayed current unverified, T08-9
    ///   `verification_unrecovered`, or was recovered without a result),
    ///   whose generation a later start rolled back (step 8's
    ///   `failed_current`): the one exception to "a final state never
    ///   changes" ([`Self::unverified_rolled_back`]);
    /// - [`Recovered::NotActivated`]: back to `approved`, its item unused.
    ///
    /// # Errors
    /// A record could not be stored or audited.
    pub async fn recovered(
        &self,
        change: ChangeId,
        outcome: Recovered,
        now: DateTime<Utc>,
    ) -> Result<Option<ChangeRecord>, ChangeError> {
        let _w = self.writes.lock().await;
        let Some(rec) = self.get(change) else {
            tracing::debug!(%change, "recovered: not a change of ours (a rollback or an adoption)");
            return Ok(None);
        };
        if let Recovered::RolledBack { failures } = &outcome
            && unverified_applied(&rec)
        {
            return self
                .unverified_rolled_back(rec, failures.clone(), now)
                .await
                .map(Some);
        }
        if !matches!(rec.state, ChangeState::Applying | ChangeState::Verifying) {
            tracing::debug!(%change, state = rec.state.as_str(), "recovered: not being applied");
            return Ok(None);
        }
        let approval = rec.decision.as_ref().and_then(|d| d.approval);
        Ok(Some(match outcome {
            Recovered::Activated {
                generation,
                previous,
                verified,
            } => {
                let unverified = (!verified).then(|| {
                    (
                        "recovered_unverified".to_owned(),
                        "the activation was recovered at start without a verification result"
                            .to_owned(),
                    )
                });
                self.activated(
                    rec,
                    None,
                    approval,
                    &Activated {
                        generation,
                        previous,
                    },
                    unverified,
                    now,
                )
                .await
            }
            Recovered::RolledBack { failures } => {
                let mut rec = rec;
                rec.result = Some(json!({"code": VERIFICATION_FAILED, "failures": failures}));
                let rec = self.end(rec, ChangeState::RolledBack, None, now).await?;
                if let Some(approval) = approval
                    && let Err(e) = self.broker.consume_at(approval, now).await
                {
                    tracing::warn!(%change, %approval, error = %e, "a rolled-back change's approval could not be marked consumed");
                }
                rec
            }
            Recovered::NotActivated => {
                if rec.state == ChangeState::Verifying {
                    tracing::warn!(%change, "recovered: verifying, but not activated; left as it is");
                    return Ok(None);
                }
                self.advance(rec, ChangeState::Approved, now)?
            }
        }))
    }

    /// An `applied` record marked `verified: false` whose generation the
    /// start's verification passed (T04 §4.3 step 8, #395 review): its
    /// `result` says `verified: true` from now on (`verified_at: "start"`),
    /// so it is not taken for unverified at every later start. Any other
    /// record is left as it is: `Ok(None)`.
    ///
    /// # Errors
    /// The record could not be stored.
    pub async fn verified_at_start(
        &self,
        change: ChangeId,
        now: DateTime<Utc>,
    ) -> Result<Option<ChangeRecord>, ChangeError> {
        let _w = self.writes.lock().await;
        let Some(mut rec) = self.get(change) else {
            return Ok(None);
        };
        if !unverified_applied(&rec) {
            return Ok(None);
        }
        if let Some(result) = rec.result.as_mut().and_then(Value::as_object_mut) {
            result.remove("code");
            result.remove("message");
            result.insert("verified".into(), json!(true));
            result.insert("verified_at".into(), json!("start"));
        }
        rec.updated_at = now;
        self.book.store(rec).map(Some)
    }

    /// An `applied` record marked `verified: false` whose generation another
    /// activation superseded during the start's verification (coordinator,
    /// 2026-12-14, #467): its `result` keeps `verified: false` and gains
    /// `reason: "superseded_at_start"`, so it is not taken for a failure.
    /// Any other record is left as it is: `Ok(None)`.
    ///
    /// # Errors
    /// The record could not be stored.
    pub async fn superseded_at_start(
        &self,
        change: ChangeId,
        now: DateTime<Utc>,
    ) -> Result<Option<ChangeRecord>, ChangeError> {
        let _w = self.writes.lock().await;
        let Some(mut rec) = self.get(change) else {
            return Ok(None);
        };
        if !unverified_applied(&rec) {
            return Ok(None);
        }
        if let Some(result) = rec.result.as_mut().and_then(Value::as_object_mut) {
            result.insert("reason".into(), json!(SUPERSEDED_AT_START));
        }
        rec.updated_at = now;
        self.book.store(rec).map(Some)
    }

    /// An `applied` record marked `verified: false` whose generation a
    /// start rolled back (step 8's `failed_current`, T04-12's person's
    /// item, coordinator 2026-12-13): `rolled_back`, its `result` keeping
    /// the generation it made, audited `change.rejected` by the kernel.
    /// The only way out of a final state, and only from this one: an
    /// applied change that verified is never rolled back here (a person's
    /// rollback is a change of its own). Its approval was used when it
    /// applied.
    async fn unverified_rolled_back(
        &self,
        mut rec: ChangeRecord,
        failures: Vec<String>,
        now: DateTime<Utc>,
    ) -> Result<ChangeRecord, ChangeError> {
        debug_assert!(unverified_applied(&rec));
        let from = rec.state;
        let made = rec.result.as_ref().map(|r| r["generation"].clone());
        rec.result = Some(json!({
            "code": VERIFICATION_FAILED,
            "failures": failures,
            "generation": made,
            "rolled_back_at": "start",
        }));
        rec.state = ChangeState::RolledBack;
        rec.updated_at = now;
        rec.finished_at = Some(now);
        self.audit
            .record(final_entry(&rec, from, None, None))
            .await
            .map_err(unavailable)?;
        self.book.store(rec)
    }

    /// The generation `done` is active: the change is applied, whatever
    /// fails from here (#269 minor 2). The record of it comes first and
    /// names the approval, so the approval's use is on record before it is
    /// marked (F04 §5.2). A record that cannot be stored stays `applying`
    /// on disk, for part 2's recovery at start (T08-8 `recover` reports
    /// the activation); memory has the truth meanwhile.
    ///
    /// `unverified` (code, why) is T08-9's [`VERIFICATION_UNRECOVERED`],
    /// or a recovered activation without its result: the generation is
    /// current and the change applied, its `result` marked
    /// `verified: false`. `by` is `None` for the kernel (a recovery).
    async fn activated(
        &self,
        rec: ChangeRecord,
        by: Option<Caller>,
        approval: Option<ApprovalId>,
        done: &Activated,
        unverified: Option<(String, String)>,
        now: DateTime<Utc>,
    ) -> ChangeRecord {
        let id = rec.id;
        let from = rec.state;
        let mut rec = rec;
        let mut result = json!({"generation": done.generation, "previous": done.previous});
        if let Some((code, message)) = unverified {
            result["verified"] = json!(false);
            result["code"] = json!(code);
            result["message"] = json!(message);
        }
        rec.result = Some(result);
        // A recovered record may be `verifying` already.
        let verifying = if rec.state == ChangeState::Verifying {
            Ok(rec.clone())
        } else {
            Self::moved(rec.clone(), ChangeState::Verifying, now)
        };
        let rec = match verifying.and_then(|r| Self::moved(r, ChangeState::Applied, now)) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(change = %id, error = %e, "an activated change is not applying");
                return rec;
            }
        };
        let entry = final_entry(&rec, from, by, Some(done.generation));
        if let Err(e) = self.audit.record(entry).await {
            tracing::error!(change = %id, error = %e, "change.applied could not be recorded");
        }
        if let Some(approval) = approval
            && let Err(e) = self.broker.consume_at(approval, now).await
        {
            tracing::warn!(%approval, error = %e, "a used change approval could not be marked consumed");
        }
        if let Err(e) = self.book.store(rec.clone()) {
            tracing::error!(change = %id, error = %e, "an applied change is stored as applying");
            self.book.records().insert(id, rec.clone());
        }
        if let Err(e) = self.supersede_locked(done.generation, now).await {
            tracing::warn!(change = %id, error = %e, "older changes are not all superseded yet");
        }
        rec
    }

    /// T08-8 refused or failed: nothing it made is active. One that
    /// changed nothing (`drift_pending`, [`START_VERIFICATION_PENDING`], an
    /// internal error) leaves the
    /// change `approved` to retry, its item unused; `generation_conflict`
    /// supersedes it (its item cancelled, `change_superseded`) and
    /// `package_failed` rolls it back. A rollback used the approval (the
    /// packages ran and were undone): the item is marked consumed once
    /// `change.rejected` (`rolled_back`) names it, as after an activation,
    /// not left approved and unused until its session closes (#269
    /// re-review minor 1). The state first: a failure to cancel or mark
    /// the item must not leave the change `applying` (a live item of a
    /// finished change is inert). A final state that cannot be recorded is
    /// not taken: the change goes back to `approved`, its item unused,
    /// where an apply meets the same failure (and an activation supersedes
    /// it).
    async fn failed(
        &self,
        mut rec: ChangeRecord,
        failure: ApplyFailure,
        now: DateTime<Utc>,
    ) -> ChangeError {
        let id = rec.id;
        let next = match failure.code.as_str() {
            "generation_conflict" => ChangeState::Superseded,
            // T08-9: rolled back after its verification failed; the
            // approval was used, as for a package step that failed.
            "package_failed" | VERIFICATION_FAILED => ChangeState::RolledBack,
            _ => ChangeState::Approved,
        };
        let back = rec.clone();
        let ended = if next == ChangeState::Approved {
            Err(None)
        } else {
            rec.result = Some(json!({"code": failure.code, "message": failure.message}));
            self.end(rec, next, None, now).await.map_err(Some)
        };
        match ended {
            Ok(_) if next == ChangeState::Superseded => {
                if let Err(e) = self
                    .broker
                    .cancel_change(id, "change_superseded", now)
                    .await
                {
                    tracing::warn!(change = %id, error = %e, "a superseded change's item could not be cancelled");
                }
            }
            Ok(rec) => {
                if let Some(approval) = rec.decision.as_ref().and_then(|d| d.approval)
                    && let Err(e) = self.broker.consume_at(approval, now).await
                {
                    tracing::warn!(change = %id, %approval, error = %e, "a rolled-back change's approval could not be marked consumed");
                }
            }
            Err(why) => {
                if let Some(e) = why {
                    tracing::error!(change = %id, error = %e, "a failed apply could not be recorded as {}", next.as_str());
                }
                if let Err(e) = self.advance(back, ChangeState::Approved, now) {
                    tracing::error!(change = %id, error = %e, "a failed apply stays applying");
                }
            }
        }
        ChangeError::Apply {
            code: failure.code,
            message: failure.message,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// #484 review: a listed path shows a backslash doubled, control
    /// characters escaped, and the bidi controls and line separators that
    /// would reorder or break what a person reads as `\u{…}`.
    #[test]
    fn a_listed_path_escapes_what_could_mislead_a_reader() {
        for (path, want) in [
            ("a\\b", "a\\\\b"),
            ("a\nb", "a\\nb"),
            ("a\u{1}b", "a\\u{1}b"),
            ("a\u{7f}b", "a\\u{7f}b"),
            ("a\u{202a}b", "a\\u{202a}b"),
            ("a\u{202e}b", "a\\u{202e}b"),
            ("a\u{2066}b", "a\\u{2066}b"),
            ("a\u{2069}b", "a\\u{2069}b"),
            ("a\u{2028}b", "a\\u{2028}b"),
            ("a\u{2029}b", "a\\u{2029}b"),
            ("plain/é.toml", "plain/é.toml"),
        ] {
            assert_eq!(listed_path(path), want, "{path:?}");
        }
    }

    /// The cut falls between escapes: one that would straddle the cap is
    /// left out whole, one that fits is kept whole, and nothing listed is
    /// longer than [`REFUSED_PATH_CHARS`].
    #[test]
    fn the_cut_never_splits_an_escape() {
        let a = |n: usize| "a".repeat(n);
        let straddles = format!("{}\u{1}{}", a(252), "b".repeat(10));
        assert_eq!(listed_path(&straddles), format!("{}…", a(252)));
        let fits = format!("{}\u{1}{}", a(250), "b".repeat(10));
        assert_eq!(listed_path(&fits), format!("{}\\u{{1}}…", a(250)));
        let exact = a(REFUSED_PATH_CHARS);
        assert_eq!(listed_path(&exact), exact, "at the cap: not cut");
        for path in [straddles, fits, a(1000)] {
            assert!(listed_path(&path).chars().count() <= REFUSED_PATH_CHARS);
        }
    }
}
