//! The approval broker (T04 §4.8, F04 §5; T04-10 part 1): items that ask a
//! person, persisted one file each under `kernel/approvals/`, with a global
//! revision for long polls; decide, cancel, consume and expire; merging,
//! the cooldown after a refusal, and the caps that keep people from
//! approving without reading (F04 §3.4).
//!
//! Every change writes the item file (temporary file, fsync, rename,
//! directory fsync), then the revision file, then its audit record. An
//! audit record that cannot be written undoes the change: rather
//! unavailable than unaudited (T04 §4.12).
//!
//! Part 2 adds the HTTP endpoints, the source check of F04 §6.2.2 and the
//! change kind (with T08-7).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, PoisonError, Weak};

use andromeda_core::encoding::{canonical_json, hex};
use andromeda_core::{ApprovalId, CallId, ChangeId, GenerationId, Principal, RiskLevel, SessionId};
use andromeda_policy::{ApprovalFacts, ApprovalStatus, ReasonCode};
use andromeda_runtime::sessions::{ApprovalPort, ApprovalRequest, PortFuture, Requested};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;

/// The broker's limits (F04 §3.4, §5.2; T04 `[limits]`, `[approvals]`).
#[derive(Debug, Clone)]
pub struct BrokerConfig {
    /// `kernel/approvals/`.
    pub dir: PathBuf,
    /// `[limits] max_pending_approvals`.
    pub max_pending: usize,
    /// Pending items per session.
    pub per_session: usize,
    /// After a refusal, the same actions in the same session are refused
    /// without asking for this long.
    pub cooldown: TimeDelta,
    /// Finished items are kept this long, and at most `retain_count` of them.
    pub retain: TimeDelta,
    pub retain_count: usize,
    /// `[approvals] call_ttl_seconds` (F04 §3.5): how long a call's item
    /// waits. `gate pre` waits this long plus 30 s.
    pub call_ttl: TimeDelta,
    /// The emergency-stop flag, read again under the broker's write lock
    /// so an approval that waited for it does not land after a stop began
    /// (#287 review; T04 §4.9).
    pub stopped: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// `[approvals] change_ttl_seconds` (F04 §3.5): how long a change's
    /// item waits.
    pub change_ttl: TimeDelta,
}

/// `[approvals] call_ttl_seconds` bounds (F04 §3.5): the daemon's own name
/// (beside `CHANGE_TTL_SECONDS`) for `andromeda_lisa::CALL_TTL_SECONDS_RANGE`,
/// which `andromeda_lisa::check_call_ttl_seconds` and `andromeda state
/// import` use (#424 review).
pub use andromeda_lisa::CALL_TTL_SECONDS_RANGE as CALL_TTL_SECONDS;

/// `[approvals] change_ttl_seconds` bounds (F04 §3.5).
pub const CHANGE_TTL_SECONDS: std::ops::RangeInclusive<u64> = 600..=604_800;

impl BrokerConfig {
    #[must_use]
    pub fn new(dir: PathBuf, max_pending: usize) -> Self {
        Self {
            dir,
            max_pending,
            per_session: 16,
            cooldown: TimeDelta::seconds(600),
            retain: TimeDelta::days(7),
            retain_count: 1000,
            call_ttl: TimeDelta::seconds(600),
            stopped: None,
            change_ttl: TimeDelta::seconds(86_400),
        }
    }

    /// Reading the emergency stop's `flag` itself.
    #[must_use]
    pub fn with_stop_flag(mut self, flag: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.stopped = Some(flag);
        self
    }

    /// With `[approvals] call_ttl_seconds`.
    ///
    /// # Errors
    /// Outside 60–3600 seconds.
    pub fn with_call_ttl_seconds(mut self, seconds: u64) -> Result<Self, String> {
        let seconds = andromeda_lisa::check_call_ttl_seconds(seconds)?;
        self.call_ttl = TimeDelta::seconds(i64::try_from(seconds).map_err(|e| e.to_string())?);
        Ok(self)
    }

    /// With `[approvals] change_ttl_seconds`.
    ///
    /// # Errors
    /// Outside 600–604 800 seconds.
    pub fn with_change_ttl_seconds(mut self, seconds: u64) -> Result<Self, String> {
        if !CHANGE_TTL_SECONDS.contains(&seconds) {
            return Err(format!(
                "approvals.change_ttl_seconds must be within 600–604800, not {seconds}"
            ));
        }
        self.change_ttl = TimeDelta::seconds(i64::try_from(seconds).map_err(|e| e.to_string())?);
        Ok(self)
    }
}

/// A change's request (F04 §5.1, `kind = change`; T08-7): what T08
/// sends when T02 asks a person about a change.
#[derive(Debug, Clone, PartialEq)]
pub struct ChangeApprovalRequest {
    pub change: ChangeId,
    /// Who proposed it, as `approval.requested` records it: the harness,
    /// an operator (asked when principal separation is degraded, T02
    /// §4.10 row 3), or the kernel for its own changes.
    pub proposer: Principal,
    /// The proposing harness session; `None` for an operator's changes and
    /// the kernel's own (a drift revert, T08-13).
    pub session: Option<SessionId>,
    pub base_generation: GenerationId,
    /// The change's `title`: the harness's words, shown as untrusted.
    pub title: String,
    /// T08 §4.5's digest of the change, which the decision binds to.
    pub digest: String,
    /// T02's reason codes (`ring1_loosen`, `executable_content`, …).
    pub reason_codes: Vec<String>,
    pub tainted: bool,
    /// F04 §5.1's change details (`proposer`, `base_generation`, `title`,
    /// `rationale`, `classification`, `operations`, `files`, `effects`,
    /// `warnings`, `why`, `taint_sources`); `ask_stats` is added here.
    pub details: Value,
}

/// Where `approval.*` and `change.*` records go (the T03 audit log in
/// production).
pub trait ApprovalAudit: Send + Sync + 'static {
    /// Write one record (synced); its sequence.
    ///
    /// # Errors
    /// It could not be written.
    fn record(&self, event: AuditEntry) -> PortFuture<'_, Result<u64, String>>;
}

/// One `approval.*` or `change.*` record.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEntry {
    pub kind: &'static str,
    pub principal: Principal,
    pub session: Option<SessionId>,
    pub call: Option<CallId>,
    /// The change concerned: a change's item, or a `change.*` record.
    pub change: Option<ChangeId>,
    /// The generation a change made (`change.applied`).
    pub generation: Option<GenerationId>,
    pub summary: String,
    pub data: Value,
}

impl ApprovalAudit for andromeda_runtime::AuditLog {
    fn record(&self, e: AuditEntry) -> PortFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            let mut event = andromeda_runtime::AuditEvent::new(e.kind, e.principal, e.summary);
            event.session = e.session;
            event.call = e.call;
            event.change = e.change;
            event.generation = e.generation;
            event.data = e.data;
            self.append(event, andromeda_runtime::Durability::Sync, Utc::now())
                .await
                .map_err(|e| e.to_string())
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Pending,
    Approved,
    Denied,
    Expired,
    Cancelled,
}

impl State {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Approve,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Once,
    Session,
}

/// Who decided (F04 §5.1): the principal, the surface it named, and how it
/// reached the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecidedBy {
    pub principal: Principal,
    pub surface: String,
    pub uid: Option<u32>,
    pub listener: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSeqs {
    pub requested_seq: Option<u64>,
    pub decided_seq: Option<u64>,
}

/// One item, as stored and as `GET /v2/approvals/{id}` shows it to the
/// operator (F04 §5.1; the call kind).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub id: ApprovalId,
    pub rev: u64,
    pub kind: String,
    pub state: State,
    pub session: Option<SessionId>,
    pub call: Option<CallId>,
    pub change: Option<ChangeId>,
    pub generation: Option<GenerationId>,
    /// The harness's words: never part of the digest; shown as untrusted.
    pub summary: String,
    pub risk: Option<RiskLevel>,
    pub reason_codes: Vec<String>,
    pub tainted: bool,
    pub scopes: Vec<Scope>,
    pub digest_kind: String,
    pub digest: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decided_by: Option<DecidedBy>,
    pub decision: Option<Decision>,
    pub scope: Option<Scope>,
    pub note: Option<String>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub cancel_cause: Option<String>,
    pub audit: AuditSeqs,
    /// T02 `ApprovalSubject` as serialized: what the digest covers.
    pub subject: Option<Value>,
    pub details: Value,
    pub challenge: Option<Value>,
}

impl Approval {
    /// Approved and not yet used, or pending: still holds its call.
    fn live(&self) -> bool {
        self.state == State::Pending
            || (self.state == State::Approved && self.consumed_at.is_none())
    }

    /// A person's refusal still in its cooldown (F04 §3.4 item 5): kept as
    /// long as it refuses the same actions.
    fn cooling(&self, now: DateTime<Utc>, cooldown: TimeDelta) -> bool {
        self.state == State::Denied
            && self.decision == Some(Decision::Deny)
            && self.decided_at.is_some_and(|t| now - t < cooldown)
    }

    fn facts(&self) -> ApprovalFacts {
        ApprovalFacts {
            id: self.id,
            digest: self.digest.clone(),
            status: match self.state {
                State::Pending => ApprovalStatus::Pending,
                State::Approved if self.consumed_at.is_some() => ApprovalStatus::Consumed,
                State::Approved => ApprovalStatus::Approved,
                State::Denied => ApprovalStatus::Denied,
                State::Expired => ApprovalStatus::Expired,
                State::Cancelled => ApprovalStatus::Cancelled,
            },
        }
    }

    /// F04 §3.4 item 5: `sha256(canonical_json({session, actions,
    /// offered_grants}))`, without the call, the input digest or times.
    fn fingerprint(&self) -> Option<String> {
        let s = self.subject.as_ref()?;
        let picked = json!({"session": s["session"], "actions": s["actions"],
                            "offered_grants": s["offered_grants"]});
        Some(hex::encode(&Sha256::digest(canonical_json::to_string(
            &picked,
        ))))
    }

    fn short(&self) -> String {
        self.id.to_string().chars().take(8).collect()
    }

    /// What the audit record says was asked, rendered by the kernel from
    /// the subject (F04 §5.7: `0b6f2c1e execute: /usr/bin/git push origin
    /// main`), never the harness's summary. The first action's main target:
    /// the program's full path and its arguments, the host (and port when
    /// one is given), the path, the package, the key; at most
    /// [`SUMMARY_CHARS`] characters and then `…`, so a cut is never hidden;
    /// controls and characters that hide or reorder text escaped (F04 §3.2
    /// item 4; #298 review).
    fn rendered(&self) -> String {
        let actions = self
            .subject
            .as_ref()
            .and_then(|s| s.get("actions"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let Some(first) = actions.first() else {
            return format!("{} {}", self.short(), self.kind);
        };
        let kind = first["kind"].as_str().unwrap_or("action");
        let what = target(kind, first);
        let mut line = format!("{} {}", self.short(), shown(kind, SUMMARY_CHARS));
        if !what.is_empty() {
            line.push_str(": ");
            line.push_str(&shown(&what, SUMMARY_CHARS));
        }
        if actions.len() > 1 {
            let _ = write!(line, " (+{} more)", actions.len() - 1);
        }
        line
    }
}

/// How much of an action an `approval.requested` summary shows.
const SUMMARY_CHARS: usize = 120;

/// The main target of one action of a subject, as text (`kind` is its
/// `kind`): what a person would need to see to know what is asked.
fn target(kind: &str, action: &Value) -> String {
    let word = |key: &str| match &action[key] {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    let words = |key: &str| -> Vec<String> {
        action[key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
            .collect()
    };
    match kind {
        "execute" => std::iter::once(word("program"))
            .chain(words("args"))
            .collect::<Vec<_>>()
            .join(" "),
        "network_request" => match action["port"].as_u64() {
            Some(port) => format!("{}:{port}", word("host")),
            None => word("host"),
        },
        "move_file" => format!("{} -> {}", word("source"), word("destination")),
        "package_change" => std::iter::once(word("manager"))
            .chain(std::iter::once(word("operation")))
            .chain(words("packages"))
            .collect::<Vec<_>>()
            .join(" "),
        "model_call" => format!("{} {}", word("provider"), word("model")),
        "system_change" => word("key"),
        "harness_change" => word("change"),
        "external_call" => format!("{} {}", word("service"), word("operation")),
        // inspect, read_file, write_file, create_directory, delete_file,
        // parse_untrusted_content; reason has nothing more.
        _ => word("path"),
    }
}

/// `text` on one line, at most `max` characters of it, then `…` if there
/// was more. Controls and characters that hide or reorder text become
/// visible escapes (`\u{202e}`), counted as the characters they show.
fn shown(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    for c in text.chars() {
        let piece = if c.is_control() || hides(c) {
            format!("\\u{{{:x}}}", u32::from(c))
        } else {
            c.to_string()
        };
        let n = piece.chars().count();
        if count + n > max {
            out.push('…');
            return out;
        }
        count += n;
        out.push_str(&piece);
    }
    out
}

/// Characters that hide or reorder text (the console's set, T10 §4.4
/// item 7): bidirectional controls, zero-width and invisible formatting
/// characters, tag characters, variation selectors, Hangul fillers, line
/// and paragraph separators.
fn hides(c: char) -> bool {
    matches!(
        u32::from(c),
        0x202a..=0x202e
            | 0x2066..=0x2069
            | 0x200b..=0x200f
            | 0x061c
            | 0x2060..=0x2064
            | 0xfeff
            | 0x00ad
            | 0x180e
            | 0x034f
            | 0x17b4
            | 0x17b5
            | 0x2028
            | 0x2029
            | 0xfe00..=0xfe0f
            | 0xe0100..=0xe01ef
            | 0xe0000..=0xe007f
            | 0x115f
            | 0x1160
            | 0x3164
            | 0xffa0
    )
}

/// Why a decision or cancellation was refused (F04 §4.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    #[error("approval {0} not found")]
    NotFound(ApprovalId),
    #[error("approval is {0}, not pending")]
    NotPending(&'static str),
    #[error("the digest does not match the approval")]
    DigestMismatch,
    #[error("{0}")]
    BadRequest(String),
    #[error("emergency stop: approvals can only be denied")]
    Stopped,
    #[error("forbidden")]
    Forbidden,
    /// The change could not be stored or audited; nothing changed.
    #[error("approvals are unavailable: {0}")]
    Unavailable(String),
}

impl ApprovalError {
    /// HTTP status, 00 §4.4 code and details.
    #[must_use]
    pub fn wire(&self) -> (u16, &'static str, Option<Value>) {
        match self {
            Self::NotFound(_) => (404, "not_found", None),
            Self::NotPending(state) => (409, "revision_conflict", Some(json!({"state": state}))),
            Self::DigestMismatch => (409, "approval_digest_mismatch", None),
            Self::BadRequest(_) => (400, "bad_request", None),
            Self::Stopped => (503, "stopped", None),
            Self::Forbidden => (403, "forbidden", None),
            Self::Unavailable(_) => (503, "storage_unavailable", None),
        }
    }
}

/// One decision, as `POST /v2/approvals/{id}/decide` carries it.
#[derive(Debug, Clone)]
pub struct Decide {
    pub decision: Decision,
    pub digest: String,
    pub scope: Option<Scope>,
    pub note: Option<String>,
    pub by: DecidedBy,
    /// Emergency stop: only denials (F04 §4.2 step 3).
    pub stopped: bool,
}

struct Book {
    items: BTreeMap<ApprovalId, Approval>,
    rev: u64,
}

/// Which audit sequence a change records on the item.
#[derive(Clone, Copy)]
enum Seq {
    Requested,
    Decided,
    None,
}

/// What follows the change items the broker moves: the change service
/// (T08 §4.6), told the changes whose items a decision, a cancel, a closed
/// session (`cancel_session`, and `cancel_stale` for what that missed) or
/// an expiry moved, once that write is done and before the broker's
/// caller is answered. So a change reflects its item's decision
/// at once, not at the next periodic follow (#409 review).
///
/// Never told of what the change service itself does to items
/// (`cancel_change`, `consume_at`): it does that holding its own lock,
/// which telling it would wait for.
pub trait ChangeFollower: Send + Sync {
    /// Follow these changes' items now. Best effort: what fails is
    /// logged, and the periodic follow tries again.
    fn items_moved(&self, changes: Vec<ChangeId>, now: DateTime<Utc>) -> PortFuture<'_, ()>;
}

struct Inner {
    cfg: BrokerConfig,
    audit: Arc<dyn ApprovalAudit>,
    book: StdMutex<Book>,
    /// Changes one at a time: file, revision, audit record, or nothing.
    writes: tokio::sync::Mutex<()>,
    rev: watch::Sender<u64>,
    /// Held weakly: the follower holds the broker.
    follower: StdMutex<Option<Weak<dyn ChangeFollower>>>,
}

/// The approval broker. Cheap to clone.
#[derive(Clone)]
pub struct ApprovalBroker {
    inner: Arc<Inner>,
}

fn io_err(path: &Path, e: &std::io::Error) -> String {
    format!("{}: {e}", path.display())
}

pub(crate) fn sync_dir(dir: &Path) -> Result<(), String> {
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err(dir, &e))
}

/// A file written in place, but its directory not synced: after a crash
/// it may be the old one again.
pub(crate) struct Unsynced(pub(crate) String);

/// Temporary file (0600), fsync, rename, directory fsync. `Err`: nothing
/// was placed, the old content stands. `Ok(Err(Unsynced))`: the new
/// content is in place, only the directory fsync failed.
pub(crate) fn place(dir: &Path, name: &str, bytes: &[u8]) -> Result<Result<(), Unsynced>, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = dir.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4()));
    let written = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        });
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(&tmp, &e));
    }
    let path = dir.join(name);
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(&path, &e));
    }
    Ok(sync_dir(dir).map_err(Unsynced))
}

/// [`place`], with an unsynced directory as an error.
pub(crate) fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    place(dir, name, bytes)?.map_err(|Unsynced(e)| e)
}

impl ApprovalBroker {
    /// Load `kernel/approvals/` (created 0700 when missing). The revision is
    /// the larger of the stored counter and the newest item's; items that
    /// expired while the kernel was down are expired now (`late`).
    ///
    /// # Errors
    /// The directory cannot be read or created, or an expiry cannot be
    /// stored or audited.
    pub async fn open(
        cfg: BrokerConfig,
        audit: Arc<dyn ApprovalAudit>,
        now: DateTime<Utc>,
    ) -> Result<Self, String> {
        if !cfg.dir.exists() {
            let mut b = fs::DirBuilder::new();
            std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
            b.create(&cfg.dir).map_err(|e| io_err(&cfg.dir, &e))?;
        }
        // As `auth.rs` treats its directory: nobody else may read it.
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &fs::symlink_metadata(&cfg.dir)
                .map_err(|e| io_err(&cfg.dir, &e))?
                .permissions(),
        );
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} is open to other users (mode {:o}); it must be 0700",
                cfg.dir.display(),
                mode & 0o777
            ));
        }
        let mut items = BTreeMap::new();
        let mut rev = fs::read_to_string(cfg.dir.join("rev"))
            .ok()
            .and_then(|t| t.trim().parse::<u64>().ok())
            .unwrap_or(0);
        for entry in fs::read_dir(&cfg.dir).map_err(|e| io_err(&cfg.dir, &e))? {
            let path = entry.map_err(|e| io_err(&cfg.dir, &e))?.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let ext = |e: &str| path.extension().is_some_and(|x| x.eq_ignore_ascii_case(e));
            if name.starts_with('.') && ext("tmp") {
                let _ = fs::remove_file(&path);
                continue;
            }
            if !ext("json") {
                continue;
            }
            if let Some(mut a) = fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice::<Approval>(&b).ok())
            {
                rev = rev.max(a.rev);
                // Only what was audited counts (F04 §6.1). An item stored
                // before its record (an older build, or a crash between the
                // two) is taken back: never asked, it is dropped; decided
                // without a record, it is pending again.
                if a.audit.requested_seq.is_none() {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                if matches!(a.state, State::Approved | State::Denied)
                    && a.audit.decided_seq.is_none()
                {
                    a.state = State::Pending;
                    a.decision = None;
                    a.scope = None;
                    a.note = None;
                    a.decided_at = None;
                    a.decided_by = None;
                    a.consumed_at = None;
                    let bytes = serde_json::to_vec(&a).map_err(|e| e.to_string())?;
                    write_atomic(&cfg.dir, &format!("{}.json", a.id), &bytes)?;
                }
                items.insert(a.id, a);
            } else {
                // An unreadable item asks nobody: the call asks again.
                tracing::warn!(path = %path.display(), "unreadable approval skipped");
            }
        }
        let (tx, _) = watch::channel(rev);
        let broker = Self {
            inner: Arc::new(Inner {
                cfg,
                audit,
                book: StdMutex::new(Book { items, rev }),
                writes: tokio::sync::Mutex::new(()),
                rev: tx,
                follower: StdMutex::new(None),
            }),
        };
        broker.expire(now, true).await?;
        broker.retain(now).await?;
        Ok(broker)
    }

    fn book(&self) -> std::sync::MutexGuard<'_, Book> {
        self.inner
            .book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Store `item` with the next revision (file, then counter), then make
    /// it visible and wake the waiters; returns it as stored. Called with
    /// `writes` held.
    fn store(&self, mut item: Approval) -> Result<Approval, String> {
        let dir = &self.inner.cfg.dir;
        let rev = self.book().rev + 1;
        item.rev = rev;
        let bytes = serde_json::to_vec(&item).map_err(|e| e.to_string())?;
        // The counter first, in memory too: a revision is never used twice,
        // even when the item then cannot be written (#238 review). A gap is
        // harmless; `open` takes the larger of the counter and the items.
        if let Err(Unsynced(e)) = place(dir, "rev", rev.to_string().as_bytes())? {
            tracing::warn!(error = %e, "the approval revision counter is not synced");
        }
        self.book().rev = rev;
        // Placed is stored: the file is the item (audited) whether or not
        // the directory sync after it succeeded, so memory follows it.
        if let Err(Unsynced(e)) = place(dir, &format!("{}.json", item.id), &bytes)? {
            tracing::warn!(error = %e, approval = %item.id, "an approval item is in place but not synced");
        }
        self.book().items.insert(item.id, item.clone());
        self.inner.rev.send_replace(rev);
        Ok(item)
    }

    /// Make `new` the item (F04 §6.1): its audit record first, then the
    /// file and the counter, then visible. A record that cannot be written
    /// changes nothing, so a decision never takes effect unrecorded. A file
    /// that cannot be written after its record leaves the item as it was:
    /// the log may then name a change that did not happen, never the other
    /// way round. Called with `writes` held.
    async fn commit(
        &self,
        mut new: Approval,
        entry: AuditEntry,
        seq: Seq,
    ) -> Result<Approval, String> {
        let at = self.inner.audit.record(entry).await?;
        match seq {
            Seq::Requested => new.audit.requested_seq = Some(at),
            Seq::Decided => new.audit.decided_seq = Some(at),
            Seq::None => {}
        }
        self.store(new)
    }

    /// The global revision, and a receiver that sees it change.
    #[must_use]
    pub fn rev(&self) -> watch::Receiver<u64> {
        self.inner.rev.subscribe()
    }

    /// One item.
    #[must_use]
    pub fn get(&self, id: ApprovalId) -> Option<Approval> {
        self.book().items.get(&id).cloned()
    }

    /// Every item, newest revision first.
    #[must_use]
    pub fn all(&self) -> Vec<Approval> {
        let mut v: Vec<Approval> = self.book().items.values().cloned().collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.rev));
        v
    }

    /// The new item for a call's request (not stored yet). It waits
    /// `[approvals] call_ttl_seconds`, whatever the request carries.
    fn new_item(
        req: ApprovalRequest,
        ttl: TimeDelta,
        now: DateTime<Utc>,
    ) -> Result<Approval, String> {
        let expires_at = now
            .checked_add_signed(ttl)
            .ok_or("the approval's expiry is out of range")?;
        let subject = serde_json::to_value(&req.subject).map_err(|e| e.to_string())?;
        let reason_codes = req.subject.reason_codes.clone();
        // F04 §5.1, all typed: `ask_stats` is added when the item is placed.
        let d = &req.details;
        let details = json!({
            "reasons": d.reasons.iter()
                .map(|r| json!({"code": r.code, "message": r.message}))
                .collect::<Vec<_>>(),
            "taint_sources": d.taint_sources,
            "taint_dropped": d.taint_dropped,
            "session_origin": d.session_origin,
            "envelope_mode": d.envelope_mode,
            // What the person also confirms for the rest of the session (F04
            // §3.3; T02 §9 item 12's keys, as `ConfirmKey::describe` words them).
            "confirms_for_session": req.confirms,
        });
        Ok(Approval {
            id: ApprovalId::new(),
            rev: 0,
            kind: "call".into(),
            state: State::Pending,
            session: Some(req.session),
            call: Some(req.call),
            change: None,
            generation: Some(req.subject.generation),
            summary: req.summary,
            risk: req.risk,
            reason_codes: reason_codes.clone(),
            tainted: req.tainted,
            // Only an untainted session can take grants for the session.
            scopes: if !req.tainted && !req.subject.offered_grants.is_empty() {
                vec![Scope::Once, Scope::Session]
            } else {
                vec![Scope::Once]
            },
            digest_kind: "call_subject".into(),
            digest: req.digest,
            created_at: now,
            expires_at,
            decided_at: None,
            decided_by: None,
            decision: None,
            scope: None,
            note: None,
            consumed_at: None,
            cancel_cause: None,
            audit: AuditSeqs::default(),
            subject: Some(subject),
            details,
            challenge: None,
        })
    }

    /// A call's request (F04 §3.4, §5.2): the pending item for the same
    /// call and digest; or a refusal (cooldown, caps); or a new item, the
    /// call's earlier live one cancelled as `replaced`.
    ///
    /// # Errors
    /// It could not be stored or audited.
    pub async fn request(
        &self,
        req: ApprovalRequest,
        now: DateTime<Utc>,
    ) -> Result<Requested, String> {
        let _w = self.inner.writes.lock().await;
        let mut item = Self::new_item(req, self.inner.cfg.call_ttl, now)?;
        let fingerprint = item.fingerprint();
        let (earlier, cooled, pending_here, pending_all, asked_hour, denied_hour) = {
            let book = self.book();
            let earlier = book
                .items
                .values()
                .find(|a| a.live() && a.session == item.session && a.call == item.call)
                .cloned();
            let cooled = book
                .items
                .values()
                .find(|a| {
                    a.cooling(now, self.inner.cfg.cooldown)
                        && a.session == item.session
                        && a.fingerprint() == fingerprint
                })
                .map(|a| a.id);
            let pending = |a: &&Approval| a.state == State::Pending;
            let here = book
                .items
                .values()
                .filter(pending)
                .filter(|a| a.session == item.session)
                .count();
            let all = book.items.values().filter(pending).count();
            let hour = |a: &&Approval| {
                a.session == item.session && now - a.created_at < TimeDelta::hours(1)
            };
            let asked = book.items.values().filter(hour).count();
            let denied = book
                .items
                .values()
                .filter(hour)
                .filter(|a| a.decision == Some(Decision::Deny))
                .count();
            (earlier, cooled, here, all, asked, denied)
        };
        if let Some(e) = &earlier
            && e.state == State::Pending
            && e.digest == item.digest
        {
            return Ok(Requested::Asked(e.id));
        }
        if let Some(denied) = cooled {
            return Ok(Requested::Refused {
                code: ReasonCode::ApprovalDenied,
                message: format!(
                    "the same actions were refused in approval {denied} less than 10 minutes ago"
                ),
            });
        }
        let replacing = earlier.as_ref().is_some_and(|e| e.state == State::Pending);
        if pending_here - usize::from(replacing) >= self.inner.cfg.per_session
            || pending_all - usize::from(replacing) >= self.inner.cfg.max_pending
        {
            return Ok(Requested::Refused {
                code: ReasonCode::TooManyPending,
                message: "too many approvals are waiting for a person".into(),
            });
        }
        if let Some(e) = earlier {
            self.cancel_inner(e, "replaced", Some(item.id), Principal::Kernel, now)
                .await?;
        }
        item.details["ask_stats"] =
            json!({"window_seconds": 3600, "asked": asked_hour + 1, "denied": denied_hour});
        // Each kind once, in the order the sources came; sources the
        // session did not keep are of a kind no one knows any more, so
        // they show as `unknown` rather than not at all (#298 review).
        let taint_dropped = item.details["taint_dropped"].as_u64().unwrap_or(0);
        let mut taint_kinds: Vec<Value> = Vec::new();
        for kind in item.details["taint_sources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t.get("kind"))
            .chain((taint_dropped > 0).then_some(&json!("unknown")))
        {
            if !taint_kinds.contains(kind) {
                taint_kinds.push(kind.clone());
            }
        }
        let entry = AuditEntry {
            kind: "approval.requested",
            principal: Principal::Harness,
            session: item.session,
            call: item.call,
            change: None,
            generation: None,
            summary: item.rendered(),
            data: json!({"approval": item.id, "kind": item.kind, "digest_kind": item.digest_kind,
                         "digest": item.digest, "risk": item.risk, "reason_codes": item.reason_codes,
                         "tainted": item.tainted, "taint_kinds": taint_kinds,
                         "taint_dropped": taint_dropped, "scopes": item.scopes,
                         "generation": item.generation, "expires_at": item.expires_at}),
        };
        let done = self.commit(item, entry, Seq::Requested).await?;
        Ok(Requested::Asked(done.id))
    }

    /// The new item for a change's request (not stored yet).
    fn new_change_item(
        req: ChangeApprovalRequest,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Approval {
        Approval {
            id: ApprovalId::new(),
            rev: 0,
            kind: "change".into(),
            state: State::Pending,
            session: req.session,
            call: None,
            change: Some(req.change),
            generation: Some(req.base_generation),
            summary: req.title,
            risk: None,
            reason_codes: req.reason_codes,
            tainted: req.tainted,
            scopes: vec![Scope::Once],
            digest_kind: "change".into(),
            digest: req.digest,
            created_at: now,
            expires_at,
            decided_at: None,
            decided_by: None,
            decision: None,
            scope: None,
            note: None,
            consumed_at: None,
            cancel_cause: None,
            audit: AuditSeqs::default(),
            subject: None,
            details: req.details,
            challenge: None,
        }
    }

    /// A change's request (F04 §5.1, T08-7): the live item for the same
    /// change and digest; or a refusal at the caps; or a new item of kind
    /// `change`, which waits `[approvals] change_ttl_seconds` and can only
    /// be approved once (`scopes = ["once"]`). A change has at most one
    /// live item: one for other content is cancelled as `replaced`.
    ///
    /// # Errors
    /// It could not be stored or audited.
    pub async fn request_change(
        &self,
        req: ChangeApprovalRequest,
        now: DateTime<Utc>,
    ) -> Result<Requested, String> {
        let _w = self.inner.writes.lock().await;
        let expires_at = now
            .checked_add_signed(self.inner.cfg.change_ttl)
            .ok_or("the approval's expiry is out of range")?;
        let (earlier, pending_here, pending_all, asked_hour, denied_hour) = {
            let book = self.book();
            let earlier = book
                .items
                .values()
                .find(|a| a.live() && a.change == Some(req.change))
                .cloned();
            let pending = |a: &&Approval| a.state == State::Pending;
            let here = req.session.map_or(0, |s| {
                book.items
                    .values()
                    .filter(pending)
                    .filter(|a| a.session == Some(s))
                    .count()
            });
            let all = book.items.values().filter(pending).count();
            let hour = |a: &&Approval| {
                a.session == req.session && now - a.created_at < TimeDelta::hours(1)
            };
            let asked = book.items.values().filter(hour).count();
            let denied = book
                .items
                .values()
                .filter(hour)
                .filter(|a| a.decision == Some(Decision::Deny))
                .count();
            (earlier, here, all, asked, denied)
        };
        if let Some(e) = &earlier
            && e.digest == req.digest
        {
            return Ok(Requested::Asked(e.id));
        }
        let replacing = earlier.as_ref().is_some_and(|e| e.state == State::Pending);
        if (req.session.is_some()
            && pending_here - usize::from(replacing) >= self.inner.cfg.per_session)
            || pending_all - usize::from(replacing) >= self.inner.cfg.max_pending
        {
            return Ok(Requested::Refused {
                code: ReasonCode::TooManyPending,
                message: "too many approvals are waiting for a person".into(),
            });
        }
        let proposer = req.proposer;
        let mut item = Self::new_change_item(req, expires_at, now);
        if let Some(d) = item.details.as_object_mut() {
            d.insert(
                "ask_stats".into(),
                json!({"window_seconds": 3600, "asked": asked_hour + 1, "denied": denied_hour}),
            );
        }
        if let Some(e) = earlier {
            self.cancel_inner(e, "replaced", Some(item.id), Principal::Kernel, now)
                .await?;
        }
        let entry = AuditEntry {
            kind: "approval.requested",
            principal: proposer,
            session: item.session,
            call: None,
            change: item.change,
            generation: None,
            summary: format!("{} approval requested for a change", item.short()),
            data: json!({"approval": item.id, "kind": item.kind, "change": item.change,
                         "digest_kind": item.digest_kind, "digest": item.digest,
                         "reason_codes": item.reason_codes, "tainted": item.tainted,
                         "scopes": item.scopes, "generation": item.generation,
                         "expires_at": item.expires_at}),
        };
        let done = self.commit(item, entry, Seq::Requested).await?;
        Ok(Requested::Asked(done.id))
    }

    /// A change's live item, cancelled because the change was withdrawn
    /// (`change_withdrawn`) or superseded (`change_superseded`) (F04 §5.2,
    /// T08 §4.6). Nothing to do when it is no longer live.
    ///
    /// # Errors
    /// It could not be stored or audited.
    pub async fn cancel_change(
        &self,
        change: ChangeId,
        cause: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ApprovalId>, String> {
        let _w = self.inner.writes.lock().await;
        let live = self
            .book()
            .items
            .values()
            .find(|a| a.live() && a.change == Some(change))
            .cloned();
        match live {
            Some(a) => Ok(Some(
                self.cancel_inner(a, cause, None, Principal::Kernel, now)
                    .await?
                    .id,
            )),
            None => Ok(None),
        }
    }

    /// The change service follows the change items this broker moves
    /// ([`ChangeFollower`]); set once the service is open.
    pub fn follow_changes(&self, follower: Weak<dyn ChangeFollower>) {
        *self
            .inner
            .follower
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(follower);
    }

    /// Tell the follower which changes' items moved, if any did: after the
    /// write lock is let go (the follower reads the broker).
    async fn moved(&self, items: &[ApprovalId], now: DateTime<Utc>) {
        let changes: Vec<ChangeId> = items
            .iter()
            .filter_map(|id| self.get(*id).and_then(|a| a.change))
            .collect();
        if changes.is_empty() {
            return;
        }
        let follower = self
            .inner
            .follower
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade);
        if let Some(follower) = follower {
            follower.items_moved(changes, now).await;
        }
    }

    /// F04 §4.2 steps 3 and 5–10; then the change of a change item
    /// follows the decision ([`ChangeFollower`]) before this returns.
    ///
    /// # Errors
    /// See [`ApprovalError`]; on any error the item is unchanged.
    pub async fn decide(
        &self,
        id: ApprovalId,
        d: Decide,
        now: DateTime<Utc>,
    ) -> Result<Approval, ApprovalError> {
        let decided = self.decided(id, d, now).await?;
        self.moved(&[decided.id], now).await;
        Ok(decided)
    }

    async fn decided(
        &self,
        id: ApprovalId,
        d: Decide,
        now: DateTime<Utc>,
    ) -> Result<Approval, ApprovalError> {
        // Who first: a caller who may not decide learns nothing about the
        // item (whether it exists, its state, its digest).
        let surfaces: &[&str] = match d.by.principal {
            Principal::Operator => &["console", "cli"],
            Principal::Host => &["macos", "android"],
            _ => return Err(ApprovalError::Forbidden),
        };
        let _w = self.inner.writes.lock().await;
        let stopped = d.stopped
            || self
                .inner
                .cfg
                .stopped
                .as_ref()
                .is_some_and(|f| f.load(std::sync::atomic::Ordering::SeqCst));
        if stopped && d.decision == Decision::Approve {
            return Err(ApprovalError::Stopped);
        }
        let old = self.get(id).ok_or(ApprovalError::NotFound(id))?;
        if old.state != State::Pending || now >= old.expires_at {
            let state = if old.state == State::Pending {
                State::Expired
            } else {
                old.state
            };
            return Err(ApprovalError::NotPending(state.as_str()));
        }
        if d.digest != old.digest {
            return Err(ApprovalError::DigestMismatch);
        }
        let scope = match (d.decision, d.scope) {
            (Decision::Deny, Some(_)) => {
                return Err(ApprovalError::BadRequest("a denial takes no scope".into()));
            }
            (Decision::Deny, None) => None,
            (Decision::Approve, s) => {
                let s = s.unwrap_or(Scope::Once);
                if !old.scopes.contains(&s) {
                    return Err(ApprovalError::BadRequest(
                        "this scope is not offered".into(),
                    ));
                }
                Some(s)
            }
        };
        if !surfaces.contains(&d.by.surface.as_str()) {
            return Err(ApprovalError::BadRequest(
                "the surface does not match the principal".into(),
            ));
        }
        if d.note.as_ref().is_some_and(|n| n.chars().count() > 500) {
            return Err(ApprovalError::BadRequest(
                "note: at most 500 characters".into(),
            ));
        }
        let mut new = old;
        new.state = if d.decision == Decision::Approve {
            State::Approved
        } else {
            State::Denied
        };
        new.decision = Some(d.decision);
        new.scope = scope;
        new.note = d.note.clone();
        new.decided_at = Some(now);
        new.decided_by = Some(d.by.clone());
        let entry = AuditEntry {
            kind: "approval.decided",
            principal: d.by.principal,
            session: new.session,
            call: new.call,
            change: new.change,
            generation: None,
            summary: format!(
                "{} {}{}",
                new.short(),
                if d.decision == Decision::Approve {
                    "approve"
                } else {
                    "deny"
                },
                scope.map_or(String::new(), |s| format!(
                    " ({})",
                    if s == Scope::Once { "once" } else { "session" }
                )),
            ),
            data: json!({"approval": new.id, "decision": d.decision, "scope": scope, "digest": new.digest,
                         "surface": d.by.surface, "uid": d.by.uid, "listener": d.by.listener,
                         "signed": null, "note": d.note}),
        };
        self.commit(new, entry, Seq::Decided)
            .await
            .map_err(ApprovalError::Unavailable)
    }

    async fn cancel_inner(
        &self,
        old: Approval,
        cause: &str,
        replaced_by: Option<ApprovalId>,
        by: Principal,
        now: DateTime<Utc>,
    ) -> Result<Approval, String> {
        let mut new = old;
        new.state = State::Cancelled;
        new.cancel_cause = Some(cause.into());
        new.decided_at = Some(now);
        let entry = AuditEntry {
            kind: "approval.cancelled",
            principal: by,
            session: new.session,
            call: new.call,
            change: new.change,
            generation: None,
            summary: format!("{} cancelled ({cause})", new.short()),
            data: json!({"approval": new.id, "cause": cause, "replaced_by": replaced_by}),
        };
        self.commit(new, entry, Seq::None).await
    }

    /// `POST /v2/approvals/{id}/cancel` (T04 §4.8): an item not yet decided,
    /// by the operator, the host, or the harness for its own session (the
    /// caller checks ownership). `by` is the audit record's principal (#287
    /// review). An item past its time is expired, not cancelled.
    ///
    /// # Errors
    /// Not found, not pending, or not stored.
    pub async fn cancel(
        &self,
        id: ApprovalId,
        cause: &str,
        by: Principal,
        now: DateTime<Utc>,
    ) -> Result<Approval, ApprovalError> {
        let cancelled = self.cancelled(id, cause, by, now).await?;
        self.moved(&[cancelled.id], now).await;
        Ok(cancelled)
    }

    async fn cancelled(
        &self,
        id: ApprovalId,
        cause: &str,
        by: Principal,
        now: DateTime<Utc>,
    ) -> Result<Approval, ApprovalError> {
        let _w = self.inner.writes.lock().await;
        let old = self.get(id).ok_or(ApprovalError::NotFound(id))?;
        if old.state != State::Pending {
            return Err(ApprovalError::NotPending(old.state.as_str()));
        }
        if now >= old.expires_at {
            return Err(ApprovalError::NotPending(State::Expired.as_str()));
        }
        self.cancel_inner(old, cause, None, by, now)
            .await
            .map_err(ApprovalError::Unavailable)
    }

    /// A closed session's live items (F04 §5.2: `session_closed`); then
    /// the changes they belonged to follow ([`ChangeFollower`]).
    ///
    /// # Errors
    /// One could not be stored or audited.
    pub async fn cancel_session(
        &self,
        session: SessionId,
        now: DateTime<Utc>,
    ) -> Result<Vec<ApprovalId>, String> {
        let mut cancelled = Vec::new();
        let done = self.session_cancelled(session, now, &mut cancelled).await;
        // Those cancelled before one failed move their changes too.
        self.moved(&cancelled, now).await;
        done.map(|()| cancelled)
    }

    async fn session_cancelled(
        &self,
        session: SessionId,
        now: DateTime<Utc>,
        out: &mut Vec<ApprovalId>,
    ) -> Result<(), String> {
        let _w = self.inner.writes.lock().await;
        let live: Vec<Approval> = self
            .book()
            .items
            .values()
            .filter(|a| a.live() && a.session == Some(session))
            .cloned()
            .collect();
        for a in live {
            out.push(
                self.cancel_inner(a, "session_closed", None, Principal::Kernel, now)
                    .await?
                    .id,
            );
        }
        Ok(())
    }

    /// Call items approved but not marked used, with the session and call
    /// each was asked for: what T03-16 settles at start, before
    /// [`Self::cancel_stale`] (an approval that allowed its call before the
    /// kernel stopped is used, not stale).
    #[must_use]
    pub fn approved_unused(&self) -> Vec<(ApprovalId, SessionId, CallId)> {
        self.book()
            .items
            .values()
            .filter(|a| a.state == State::Approved && a.consumed_at.is_none())
            .filter_map(|a| Some((a.id, a.session?, a.call?)))
            .collect()
    }

    /// At start (T04-10 part 2b): the live items of sessions that closed
    /// while the kernel was down are cancelled as `session_closed`, and
    /// call items asked under another generation or posture than the one
    /// now in force as `generation_changed` or `posture_changed`: their
    /// digests can never match again (F04 §5.1). Also the reload's, once a
    /// generation or the posture changes while running (T04-11). Then the
    /// changes they belonged to follow ([`ChangeFollower`]).
    ///
    /// # Errors
    /// One could not be stored or audited.
    pub async fn cancel_stale(
        &self,
        is_open: impl Fn(SessionId) -> bool,
        generation: GenerationId,
        posture_digest: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<ApprovalId>, String> {
        let mut cancelled = Vec::new();
        let done = self
            .stale_cancelled(is_open, generation, posture_digest, now, &mut cancelled)
            .await;
        self.moved(&cancelled, now).await;
        done.map(|()| cancelled)
    }

    async fn stale_cancelled(
        &self,
        is_open: impl Fn(SessionId) -> bool,
        generation: GenerationId,
        posture_digest: &str,
        now: DateTime<Utc>,
        out: &mut Vec<ApprovalId>,
    ) -> Result<(), String> {
        let _w = self.inner.writes.lock().await;
        let live: Vec<(Approval, &'static str)> = self
            .book()
            .items
            .values()
            .filter(|a| a.live())
            .filter_map(|a| {
                let subject = a.subject.as_ref();
                let cause = if a.session.is_some_and(|s| !is_open(s)) {
                    "session_closed"
                } else if a.kind == "call" && a.generation != Some(generation) {
                    "generation_changed"
                } else if a.kind == "call"
                    && subject.and_then(|s| s["posture_digest"].as_str()) != Some(posture_digest)
                {
                    "posture_changed"
                } else {
                    return None;
                };
                Some((a.clone(), cause))
            })
            .collect();
        for (a, cause) in live {
            out.push(
                self.cancel_inner(a, cause, None, Principal::Kernel, now)
                    .await?
                    .id,
            );
        }
        Ok(())
    }

    /// Pending items past their time become `expired`, which is a refusal
    /// (F04 §3.5). `late` marks those found at start. Then the changes
    /// they belonged to follow ([`ChangeFollower`]).
    ///
    /// # Errors
    /// One could not be stored or audited.
    pub async fn expire(&self, now: DateTime<Utc>, late: bool) -> Result<Vec<ApprovalId>, String> {
        let mut expired = Vec::new();
        let done = self.expired(now, late, &mut expired).await;
        self.moved(&expired, now).await;
        done.map(|()| expired)
    }

    async fn expired(
        &self,
        now: DateTime<Utc>,
        late: bool,
        out: &mut Vec<ApprovalId>,
    ) -> Result<(), String> {
        let _w = self.inner.writes.lock().await;
        let due: Vec<Approval> = self
            .book()
            .items
            .values()
            .filter(|a| a.state == State::Pending && a.expires_at <= now)
            .cloned()
            .collect();
        for mut new in due {
            new.state = State::Expired;
            let entry = AuditEntry {
                kind: "approval.expired",
                principal: Principal::Kernel,
                session: new.session,
                call: new.call,
                change: new.change,
                generation: None,
                summary: format!("{} expired", new.short()),
                data: json!({"approval": new.id, "created_at": new.created_at,
                             "expires_at": new.expires_at, "late": late}),
            };
            out.push(self.commit(new, entry, Seq::None).await?.id);
        }
        Ok(())
    }

    /// Finished items older than the retention, or beyond the newest
    /// `retain_count`, are deleted (F04 §5.2). Live ones always stay, and so
    /// does a person's refusal in its cooldown: flooding the book with
    /// finished items must not clear it (F04 §3.4 item 5, §6.2 item 16).
    ///
    /// # Errors
    /// A file cannot be removed.
    pub async fn retain(&self, now: DateTime<Utc>) -> Result<Vec<ApprovalId>, String> {
        let _w = self.inner.writes.lock().await;
        let cfg = &self.inner.cfg;
        // Oldest first: by when it finished, then (the same instant, a
        // clock that did not move) by request order. The id is random and
        // would order a tie by chance (#238 CI).
        let mut done: Vec<(DateTime<Utc>, Option<u64>, ApprovalId)> = self
            .book()
            .items
            .values()
            .filter(|a| !a.live() && !a.cooling(now, cfg.cooldown))
            .map(|a| {
                let finished = a.decided_at.unwrap_or(a.expires_at);
                (finished, a.audit.requested_seq, a.id)
            })
            .collect();
        done.sort();
        let excess = done.len().saturating_sub(cfg.retain_count);
        let gone: Vec<ApprovalId> = done
            .iter()
            .enumerate()
            .filter(|(i, (at, _, _))| *i < excess || now - *at > cfg.retain)
            .map(|(_, (_, _, id))| *id)
            .collect();
        for id in &gone {
            let path = cfg.dir.join(format!("{id}.json"));
            fs::remove_file(&path).map_err(|e| io_err(&path, &e))?;
            self.book().items.remove(id);
        }
        if !gone.is_empty() {
            sync_dir(&cfg.dir)?;
        }
        Ok(gone)
    }

    /// Set `consumed_at` to `now`, once (F04 §5.2); idempotent. No audit
    /// record of its own: the record of the use names the approval
    /// (`call.authorized` for a call; `change.applied`, or `change.rejected`
    /// for a rollback, written first, for a change). Under `writes`, like
    /// every change: each revision is used once, and a cancellation and a
    /// consumption never overwrite each other.
    ///
    /// # Errors
    /// The item is unknown or could not be stored.
    pub async fn consume_at(&self, id: ApprovalId, now: DateTime<Utc>) -> Result<(), String> {
        let _w = self.inner.writes.lock().await;
        let Some(item) = self.get(id) else {
            return Err(format!("approval {id} not found"));
        };
        if item.state != State::Approved || item.consumed_at.is_some() {
            return Ok(());
        }
        let mut new = item;
        new.consumed_at = Some(now);
        self.store(new).map(|_| ())
    }

    /// Wait until `id` is no longer pending, or `max` passes; its item.
    pub async fn wait(&self, id: ApprovalId, max: std::time::Duration) -> Option<Approval> {
        let mut rx = self.rev();
        let deadline = tokio::time::Instant::now() + max;
        loop {
            let item = self.get(id)?;
            if item.state != State::Pending {
                return Some(item);
            }
            if tokio::time::timeout_at(deadline, rx.changed())
                .await
                .is_err()
            {
                return Some(item);
            }
        }
    }
}

impl ApprovalPort for ApprovalBroker {
    fn request(&self, req: ApprovalRequest) -> PortFuture<'_, Result<Requested, String>> {
        Box::pin(async move { ApprovalBroker::request(self, req, Utc::now()).await })
    }

    fn view(&self, id: ApprovalId) -> Option<ApprovalFacts> {
        self.get(id).map(|a| a.facts())
    }

    fn for_session(&self, id: ApprovalId) -> bool {
        self.get(id)
            .is_some_and(|a| a.state == State::Approved && a.scope == Some(Scope::Session))
    }

    /// The session's live items are cancelled as `session_closed`.
    fn session_closed(&self, session: SessionId) -> PortFuture<'_, Result<(), String>> {
        Box::pin(async move {
            ApprovalBroker::cancel_session(self, session, Utc::now())
                .await
                .map(|_| ())
        })
    }

    /// [`ApprovalBroker::consume_at`] now.
    fn consume(&self, id: ApprovalId) -> PortFuture<'_, Result<(), String>> {
        Box::pin(async move { self.consume_at(id, Utc::now()).await })
    }
}
