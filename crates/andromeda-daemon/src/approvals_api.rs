//! `GET /v2/approvals`, `GET /v2/approvals/{id}`,
//! `POST /v2/approvals/{id}/decide` and `POST /v2/approvals/{id}/cancel`
//! (T04-10 part 2; F04 §4.2, §5.4, §5.5) over the broker.
//!
//! - **Who sees what** (F04 §5.4): operator and host see everything; the
//!   harness only the items of sessions it created, without who decided
//!   from which uid or listener; the viewer only ids, kinds, states, risk,
//!   taint, action kinds, the session's first 8 characters and the times.
//!   An item the caller may not see is 404, as if it did not exist. Lists
//!   leave out `subject`, `details`, `challenge` and `note` and add
//!   `action_kinds`.
//! - **Long polls**: a list with `since_rev` equal to the current revision
//!   waits (at most `wait_seconds`, 25) for the next one; any other value
//!   answers at once, and the answer is always the whole filtered list. A
//!   pending item waits for its decision the same way.
//! - **Decisions** follow F04 §4.2: the endpoint table admits operator and
//!   host; the body is at most 4 KiB with no unknown field; during an
//!   emergency stop only a denial; an operator on the control socket must
//!   pass the origin check (F04 §6.2.2, [`crate::origin`]), else 403
//!   `agent_surface` with the evidence; the broker checks the rest.
//! - **Cancellation**: `gate pre` gives up on an item when its hook times
//!   out (body `{}`); the harness for its own sessions, operator and host
//!   for any. The cause is `abandoned`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use andromeda_core::{ApprovalId, Principal, SessionId};
use andromeda_runtime::sessions::PortFuture;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::approvals::{
    Approval, ApprovalBroker, ApprovalError, Decide, DecidedBy, Decision, Scope, State as ItemState,
};
use crate::endpoints::error;
use crate::listen::Caller;
use crate::peer::ListenerKind;

/// `wait_seconds` above this is refused (clients give up after 30 s of
/// silence).
pub const MAX_WAIT_SECONDS: u64 = 25;
/// `limit`'s range and default.
pub const MAX_LIMIT: usize = 200;
pub const DEFAULT_LIMIT: usize = 50;
/// A decision's body (F04 §4.2 step 2).
pub const MAX_DECIDE_BODY: usize = 4096;
/// `note` (F04 §5.5).
pub const MAX_NOTE_CHARS: usize = 500;
/// The cause of `POST …/cancel` (F04 §5.1's `cancel_cause`).
pub const CANCEL_CAUSE: &str = "abandoned";

/// The origin check: why a decision from this peer (its PID and that
/// process's start time at accept) is refused, given the agents' UIDs and
/// the helper's cgroup base.
pub type OriginCheck = fn(Option<i32>, Option<u64>, &crate::origin::OriginFacts) -> Option<String>;

/// The base of the helper's spawn cgroups for check 2 (F04 §6.2.2), read
/// at each decision: `boot` reads step 7's link, the connection current
/// then ([`delegated_cgroup_base`] of its handshake). `None` gives check 2
/// no evidence.
pub type CgroupBase = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// Check 2's evidence from a helper's handshake: `HelloOk.capabilities.
/// cgroup.base` only when `cgroup.delegated` is true. An undelegated
/// helper reports its own cgroup, which is no spawn's (T06 §4.10.1, T04
/// §4.3 step 7, F04 §6.2.2); no handshake, no base.
#[must_use]
pub fn delegated_cgroup_base(
    handshake: Option<&andromeda_executor::proto::HelperCapabilities>,
) -> Option<String> {
    let cgroup = &handshake?.cgroup;
    if !cgroup.delegated {
        return None;
    }
    cgroup
        .base
        .as_ref()
        .map(|base| base.to_string_lossy().into_owned())
}

/// What the origin check compares the caller with, now: the agents' UIDs
/// and the helper's cgroup base as step 7's link reports it at this
/// decision.
fn origin_facts(s: &ApprovalsState) -> crate::origin::OriginFacts {
    crate::origin::OriginFacts {
        agents: s.agents.clone(),
        cgroup_base: (s.cgroup_base)(),
    }
}

/// Whether the harness created a session (`SessionService::harness_owns`;
/// nothing before the session service runs). Asynchronous: a closed
/// session's log is read on the blocking pool under the session service's
/// `COLD_READS` permit (#441 review).
pub type Owns = Arc<dyn Fn(SessionId) -> PortFuture<'static, bool> + Send + Sync>;

/// What the handlers share.
#[derive(Clone)]
pub struct ApprovalsState {
    pub broker: ApprovalBroker,
    pub owns: Owns,
    pub stopped: Arc<AtomicBool>,
    /// `lisa`'s and `agent`'s UIDs.
    pub agents: Vec<u32>,
    /// The helper's cgroup base, read at each decision (not once: the link
    /// reconnects, and a new handshake may report another base).
    pub cgroup_base: CgroupBase,
    pub origin: OriginCheck,
}

/// How much of an item a principal sees (F04 §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    Full,
    Harness,
    Viewer,
}

impl Audience {
    /// `None`: no access at all (the tool).
    #[must_use]
    pub const fn of(principal: Principal) -> Option<Self> {
        match principal {
            Principal::Operator | Principal::Host => Some(Self::Full),
            Principal::Harness => Some(Self::Harness),
            Principal::Viewer => Some(Self::Viewer),
            _ => None,
        }
    }
}

/// `GET /v2/approvals`'s query (F04 §5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListQuery {
    /// `None` for `all`.
    pub state: Option<ItemState>,
    pub kind: Option<String>,
    pub session: Option<SessionId>,
    pub since_rev: Option<u64>,
    pub wait: Duration,
    pub limit: usize,
    pub before_rev: Option<u64>,
}

/// Strict: unknown or repeated keys, and values out of range, are refused.
///
/// # Errors
/// What is wrong, for a 400.
pub fn parse_list(raw: Option<&str>) -> Result<ListQuery, String> {
    let mut q = ListQuery {
        state: Some(ItemState::Pending),
        kind: None,
        session: None,
        since_rev: None,
        wait: Duration::ZERO,
        limit: DEFAULT_LIMIT,
        before_rev: None,
    };
    let mut seen = Vec::new();
    for (key, value) in pairs(raw)? {
        if seen.contains(&key) {
            return Err(format!("{key} is given twice"));
        }
        seen.push(key);
        match key {
            "state" => {
                q.state = match value {
                    "all" => None,
                    "pending" => Some(ItemState::Pending),
                    "approved" => Some(ItemState::Approved),
                    "denied" => Some(ItemState::Denied),
                    "expired" => Some(ItemState::Expired),
                    "cancelled" => Some(ItemState::Cancelled),
                    _ => return Err(format!("state {value:?} is not one of the states")),
                }
            }
            "kind" => match value {
                "call" | "change" => q.kind = Some(value.to_owned()),
                _ => return Err(format!("kind {value:?} is not call or change")),
            },
            "session" => {
                q.session = Some(
                    value
                        .parse()
                        .map_err(|_| format!("session {value:?} is not a session id"))?,
                );
            }
            "since_rev" => q.since_rev = Some(number(key, value)?),
            "wait_seconds" => q.wait = wait(value)?,
            "limit" => {
                let n = number(key, value)?;
                q.limit = usize::try_from(n)
                    .ok()
                    .filter(|n| (1..=MAX_LIMIT).contains(n))
                    .ok_or_else(|| format!("limit must be 1 to {MAX_LIMIT}"))?;
            }
            "before_rev" => q.before_rev = Some(number(key, value)?),
            _ => return Err(format!("unknown parameter {key}")),
        }
    }
    Ok(q)
}

/// `GET /v2/approvals/{id}`'s only parameter.
///
/// # Errors
/// As [`parse_list`].
pub fn parse_wait(raw: Option<&str>) -> Result<Duration, String> {
    let mut out = None;
    for (key, value) in pairs(raw)? {
        if key != "wait_seconds" {
            return Err(format!("unknown parameter {key}"));
        }
        if out.is_some() {
            return Err("wait_seconds is given twice".into());
        }
        out = Some(wait(value)?);
    }
    Ok(out.unwrap_or(Duration::ZERO))
}

/// `key=value` pairs; values are ids, numbers and words, so nothing is
/// percent-decoded and anything else is refused.
fn pairs(raw: Option<&str>) -> Result<Vec<(&str, &str)>, String> {
    let Some(raw) = raw.filter(|r| !r.is_empty()) else {
        return Ok(Vec::new());
    };
    raw.split('&')
        .map(|pair| {
            let (key, value) = pair
                .split_once('=')
                .ok_or_else(|| format!("{pair:?} has no value"))?;
            if value.is_empty()
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(format!("{key} has an invalid value"));
            }
            Ok((key, value))
        })
        .collect()
}

fn number(key: &str, value: &str) -> Result<u64, String> {
    value
        .parse()
        .map_err(|_| format!("{key} must be a non-negative integer"))
}

fn wait(value: &str) -> Result<Duration, String> {
    let n = number("wait_seconds", value)?;
    if n > MAX_WAIT_SECONDS {
        return Err(format!("wait_seconds must be 0 to {MAX_WAIT_SECONDS}"));
    }
    Ok(Duration::from_secs(n))
}

/// The kinds of the subject's actions, in order, each once.
fn action_kinds(a: &Approval) -> Value {
    let mut kinds: Vec<Value> = Vec::new();
    let actions = a
        .subject
        .as_ref()
        .and_then(|s| s.get("actions"))
        .and_then(Value::as_array);
    for kind in actions.into_iter().flatten().filter_map(|x| x.get("kind")) {
        if !kinds.contains(kind) {
            kinds.push(kind.clone());
        }
    }
    Value::Array(kinds)
}

/// `a` as `audience` may see it: in a list (`list`) or alone.
#[must_use]
pub fn render(a: &Approval, audience: Audience, list: bool) -> Value {
    let mut v = serde_json::to_value(a).unwrap_or_default();
    let Some(obj) = v.as_object_mut() else {
        return v;
    };
    if audience == Audience::Viewer {
        let mut out = Map::new();
        for key in [
            "id",
            "rev",
            "kind",
            "state",
            "risk",
            "tainted",
            "created_at",
            "expires_at",
            "decided_at",
            "consumed_at",
        ] {
            if let Some(value) = obj.remove(key) {
                out.insert(key.into(), value);
            }
        }
        out.insert(
            "session".into(),
            a.session.map_or(Value::Null, |s| {
                Value::String(s.to_string().chars().take(8).collect())
            }),
        );
        out.insert("action_kinds".into(), action_kinds(a));
        return Value::Object(out);
    }
    if let Some(by) = obj.get_mut("decided_by").and_then(Value::as_object_mut) {
        by.remove("uid");
        if audience == Audience::Harness {
            by.remove("listener");
        } else if !list {
            // The operator's own view keeps it.
            by.insert(
                "uid".into(),
                json!(a.decided_by.as_ref().and_then(|d| d.uid)),
            );
        }
    }
    if list {
        for key in ["subject", "details", "challenge", "note"] {
            obj.remove(key);
        }
        obj.insert("action_kinds".into(), action_kinds(a));
    }
    v
}

impl ApprovalsState {
    /// Of `sessions`, those the harness created: each asked once per
    /// request, however many items name it (#287 review), one after
    /// another. `harness_owns` reads a closed session's whole log on the
    /// blocking pool under the session service's `COLD_READS` permit, so a
    /// listing never runs a read on an async thread nor beside another
    /// whole-log read (#441 review).
    async fn owned(&self, sessions: BTreeSet<SessionId>) -> BTreeSet<SessionId> {
        let mut owned = BTreeSet::new();
        for id in sessions {
            if (self.owns)(id).await {
                owned.insert(id);
            }
        }
        owned
    }

    /// Of `items`, those `audience` may see at all.
    async fn visible(&self, items: Vec<Approval>, audience: Audience) -> Vec<Approval> {
        match audience {
            Audience::Full | Audience::Viewer => items,
            Audience::Harness => {
                let owned = self
                    .owned(items.iter().filter_map(|a| a.session).collect())
                    .await;
                items
                    .into_iter()
                    .filter(|a| a.session.is_some_and(|s| owned.contains(&s)))
                    .collect()
            }
        }
    }

    /// `id`, if `audience` may see it.
    async fn visible_one(&self, id: &str, audience: Audience) -> Option<Approval> {
        let item = self.broker.get(id.parse::<ApprovalId>().ok()?)?;
        self.visible(vec![item], audience).await.pop()
    }

    /// Pending items past their time are expired before anyone is shown
    /// them, until `maintain` runs on a timer (#287 review): never listed,
    /// counted or cancelled as pending.
    async fn settle(&self) {
        if let Err(e) = self.broker.expire(Utc::now(), false).await {
            tracing::warn!(error = %e, "overdue approvals could not be expired");
        }
    }
}

fn bad_request(message: impl Into<String>) -> Response {
    error(StatusCode::BAD_REQUEST, "bad_request", message, None)
}

fn forbidden() -> Response {
    error(
        StatusCode::FORBIDDEN,
        "forbidden",
        "this principal may not use approvals",
        None,
    )
}

fn not_found(id: &str) -> Response {
    error(
        StatusCode::NOT_FOUND,
        "not_found",
        format!("approval {id} not found"),
        None,
    )
}

fn refused(e: &ApprovalError) -> Response {
    let (status, code, details) = e.wire();
    error(
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        code,
        e.to_string(),
        details,
    )
}

/// `GET /v2/approvals`.
pub async fn list(
    State(s): State<ApprovalsState>,
    Extension(caller): Extension<Caller>,
    RawQuery(raw): RawQuery,
) -> Response {
    let Some(audience) = Audience::of(caller.principal) else {
        return forbidden();
    };
    let q = match parse_list(raw.as_deref()) {
        Ok(q) => q,
        Err(m) => return bad_request(m),
    };
    if audience == Audience::Harness
        && let Some(id) = q.session
        && s.owned(BTreeSet::from([id])).await.is_empty()
    {
        return error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "the harness sees only its own sessions",
            None,
        );
    }
    let mut rx = s.broker.rev();
    if let Some(since) = q.since_rev {
        let now = *rx.borrow_and_update();
        if now == since && !q.wait.is_zero() {
            let _ = tokio::time::timeout(q.wait, rx.changed()).await;
        }
    }
    s.settle().await;
    let rev = *rx.borrow();
    let mut shown: Vec<Approval> = s
        .visible(s.broker.all(), audience)
        .await
        .into_iter()
        .filter(|a| q.kind.as_ref().is_none_or(|k| *k == a.kind))
        .filter(|a| q.session.is_none_or(|id| a.session == Some(id)))
        .collect();
    let pending = shown
        .iter()
        .filter(|a| a.state == ItemState::Pending)
        .count();
    shown.retain(|a| {
        q.state.is_none_or(|st| a.state == st) && q.before_rev.is_none_or(|b| a.rev < b)
    });
    shown.sort_by_key(|a| std::cmp::Reverse(a.rev));
    let more = shown.len() > q.limit;
    shown.truncate(q.limit);
    let next = if more {
        shown.last().map(|a| a.rev)
    } else {
        None
    };
    Json(json!({
        "rev": rev,
        "counts": {"pending": pending},
        "approvals": shown.iter().map(|a| render(a, audience, true)).collect::<Vec<_>>(),
        "next_before_rev": next,
    }))
    .into_response()
}

/// `GET /v2/approvals/{id}`.
pub async fn get(
    State(s): State<ApprovalsState>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let Some(audience) = Audience::of(caller.principal) else {
        return forbidden();
    };
    let wait = match parse_wait(raw.as_deref()) {
        Ok(w) => w,
        Err(m) => return bad_request(m),
    };
    s.settle().await;
    let Some(mut item) = s.visible_one(&id, audience).await else {
        return not_found(&id);
    };
    if item.state == ItemState::Pending && !wait.is_zero() {
        // At most until it expires; then it is expired, not pending.
        let left = (item.expires_at - Utc::now()).to_std().unwrap_or_default();
        item = s.broker.wait(item.id, wait.min(left)).await.unwrap_or(item);
        if item.state == ItemState::Pending && Utc::now() >= item.expires_at {
            s.settle().await;
            item = s.broker.get(item.id).unwrap_or(item);
        }
    }
    Json(json!({"approval": render(&item, audience, false)})).into_response()
}

/// `POST /v2/approvals/{id}/decide`'s body (F04 §5.5).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideBody {
    decision: Decision,
    digest: String,
    #[serde(default)]
    scope: Option<Scope>,
    surface: String,
    #[serde(default)]
    note: Option<String>,
}

/// `POST /v2/approvals/{id}/decide`.
pub async fn decide(
    State(s): State<ApprovalsState>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    // Step 1 is the endpoint table's; the broker checks the principal again.
    if Audience::of(caller.principal) != Some(Audience::Full) {
        return forbidden();
    }
    // Step 2.
    if body.len() > MAX_DECIDE_BODY {
        return bad_request(format!("the body exceeds {MAX_DECIDE_BODY} bytes"));
    }
    let b: DecideBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => return bad_request(format!("the body is not a decision: {e}")),
    };
    if b.digest.len() != 64
        || !b
            .digest
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return bad_request("digest must be 64 lowercase hexadecimal characters");
    }
    if b.note
        .as_ref()
        .is_some_and(|n| n.chars().count() > MAX_NOTE_CHARS)
    {
        return bad_request(format!("note exceeds {MAX_NOTE_CHARS} characters"));
    }
    // Step 3.
    let stopped = s.stopped.load(Ordering::SeqCst);
    if stopped && b.decision == Decision::Approve {
        return refused(&ApprovalError::Stopped);
    }
    // Step 4.
    if caller.principal == Principal::Operator
        && caller.listener == ListenerKind::Control
        && let Some(evidence) = (s.origin)(caller.pid, caller.pid_start, &origin_facts(&s))
    {
        tracing::warn!(pid = ?caller.pid, %evidence, "a decision from the agent's surface was refused");
        return error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "decisions are not taken from the agent's surface",
            Some(json!({"reason": "agent_surface", "evidence": evidence})),
        );
    }
    // Steps 5–10.
    let Ok(id) = id.parse::<ApprovalId>() else {
        return not_found(&id);
    };
    let d = Decide {
        decision: b.decision,
        digest: b.digest,
        scope: b.scope,
        note: b.note,
        by: DecidedBy {
            principal: caller.principal,
            surface: b.surface,
            uid: caller.uid,
            listener: Some(caller.listener.as_str().to_owned()),
        },
        stopped,
    };
    match s.broker.decide(id, d, Utc::now()).await {
        Ok(a) => Json(json!({"approval": render(&a, Audience::Full, false)})).into_response(),
        Err(e) => refused(&e),
    }
}

/// `POST /v2/approvals/{id}/cancel`.
pub async fn cancel(
    State(s): State<ApprovalsState>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Some(audience @ (Audience::Full | Audience::Harness)) = Audience::of(caller.principal)
    else {
        return forbidden();
    };
    // `{}` (gate pre sends it), or nothing.
    let empty = body.iter().all(u8::is_ascii_whitespace)
        || serde_json::from_slice::<Map<String, Value>>(&body).is_ok_and(|m| m.is_empty());
    if !empty {
        return bad_request("the body must be {}");
    }
    s.settle().await;
    let Some(item) = s.visible_one(&id, audience).await else {
        return not_found(&id);
    };
    match s
        .broker
        .cancel(item.id, CANCEL_CAUSE, caller.principal, Utc::now())
        .await
    {
        Ok(a) => Json(json!({"approval": render(&a, audience, false)})).into_response(),
        Err(e) => refused(&e),
    }
}
