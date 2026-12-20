//! `GET /v2/audit` (T03 §4.8, §4.4.4; T03-10, T03-11): the query string,
//! the principal's scope, the response, and the long poll. `andromedad`
//! passes the raw query string, the caller's principal and the two
//! services; everything else is here.
//!
//! | Caller | Sees | Shaped |
//! |---|---|---|
//! | operator, host | everything | as stored |
//! | harness | only with `session=<id>` of a session it created, else 403 | `data` without `uid` and `peer_pid` |
//! | viewer | everything | `summary` null, no `prev`, `data` only from the whitelist, `"redacted": true` |
//!
//! Any other principal is refused (the endpoint table already does).

use std::time::Duration;

use andromeda_core::{AuditRecord, CallId, ChangeId, GenerationId, Principal, SessionId};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};

use crate::audit::{AuditLog, AuditQuery};
use crate::sessions::wire::WireError;
use crate::sessions::{SessionError, SessionService};

pub const DEFAULT_LIMIT: usize = 100;
pub const MAX_LIMIT: usize = 1000;
pub const MAX_WAIT_SECONDS: u64 = 30;
/// At most this many `kind` values in one query (#226 review).
pub const MAX_KINDS: usize = 32;
/// At most this many long polls wait at once; past it a query answers at
/// once, as if `wait_seconds` were 0 (#226 review).
pub const MAX_WAITING: usize = 16;

/// The long polls waiting now.
static WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One waiting long poll, counted while it lives.
struct Waiting;

impl Waiting {
    fn enter() -> Option<Self> {
        use std::sync::atomic::Ordering;
        let mut n = WAITING.load(Ordering::SeqCst);
        while n < MAX_WAITING {
            match WAITING.compare_exchange(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Some(Self),
                Err(now) => n = now,
            }
        }
        None
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        WAITING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The query string of `GET /v2/audit`, checked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditParams {
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub kinds: Vec<String>,
    pub principal: Option<Principal>,
    pub session: Option<SessionId>,
    pub call: Option<CallId>,
    pub change: Option<ChangeId>,
    pub generation: Option<GenerationId>,
    pub after_seq: Option<u64>,
    pub before_seq: Option<u64>,
    pub limit: usize,
    pub wait_seconds: u64,
}

/// An event name (`call.authorized`) or a prefix (`call.*`), as `kind`
/// takes it.
pub(crate) fn valid_kind(value: &str) -> bool {
    let name = value.strip_suffix(".*").unwrap_or(value);
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_')
}

pub(crate) fn bad(reason: &str, message: impl Into<String>) -> WireError {
    WireError {
        status: 400,
        code: "bad_request",
        message: message.into(),
        details: Some(json!({"reason": reason})),
    }
}

pub(crate) fn forbidden(message: &str) -> WireError {
    WireError {
        status: 403,
        code: "forbidden",
        message: message.into(),
        details: None,
    }
}

/// `%XX` and `+` decoding of one query component.
fn decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn parse_value<T: std::str::FromStr>(key: &str, value: &str) -> Result<T, WireError> {
    value
        .parse()
        .map_err(|_| bad("invalid_value", format!("{key}: invalid value")))
}

fn json_value<T: serde::de::DeserializeOwned>(key: &str, value: &str) -> Result<T, WireError> {
    serde_json::from_value(Value::String(value.to_owned()))
        .map_err(|_| bad("invalid_value", format!("{key}: invalid value")))
}

impl AuditParams {
    /// Parse a raw query string (`kind` may repeat; every other key at
    /// most once; unknown keys refused).
    ///
    /// # Errors
    /// 400 `bad_request` for an unknown or repeated key, an invalid value,
    /// `since > until`, a `limit` of 0 or over 1000, both cursors, or a
    /// `wait_seconds` over 30 or without `after_seq`.
    pub fn parse(query: &str) -> Result<Self, WireError> {
        let mut p = Self {
            limit: DEFAULT_LIMIT,
            ..Self::default()
        };
        let mut seen = std::collections::BTreeSet::new();
        for pair in query.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let (Some(key), Some(value)) = (decode(k), decode(v)) else {
                return Err(bad("invalid_encoding", "the query string is not valid"));
            };
            if key != "kind" && !seen.insert(key.clone()) {
                return Err(bad("repeated_parameter", format!("{key}: given twice")));
            }
            match key.as_str() {
                "since" => p.since = Some(parse_value(&key, &value)?),
                "until" => p.until = Some(parse_value(&key, &value)?),
                "kind" => {
                    if !valid_kind(&value) {
                        return Err(bad(
                            "invalid_value",
                            "kind: an event name or a prefix like call.*",
                        ));
                    }
                    if p.kinds.len() == MAX_KINDS {
                        return Err(bad(
                            "too_many_values",
                            format!("kind: at most {MAX_KINDS} values"),
                        ));
                    }
                    p.kinds.push(value);
                }
                "principal" => p.principal = Some(json_value(&key, &value)?),
                "session" => p.session = Some(json_value(&key, &value)?),
                "call" => p.call = Some(json_value(&key, &value)?),
                "change" => p.change = Some(json_value(&key, &value)?),
                "generation" => {
                    let n: u64 = parse_value(&key, &value)?;
                    p.generation = Some(
                        serde_json::from_value(json!(n))
                            .map_err(|_| bad("invalid_value", "generation: invalid value"))?,
                    );
                }
                "after_seq" => p.after_seq = Some(parse_value(&key, &value)?),
                "before_seq" => p.before_seq = Some(parse_value(&key, &value)?),
                "limit" => p.limit = parse_value(&key, &value)?,
                "wait_seconds" => p.wait_seconds = parse_value(&key, &value)?,
                _ => {
                    return Err(bad(
                        "unknown_parameter",
                        format!("{key}: unknown parameter"),
                    ));
                }
            }
        }
        if let (Some(a), Some(b)) = (p.since, p.until)
            && a > b
        {
            return Err(bad("since_after_until", "since is after until"));
        }
        if !(1..=MAX_LIMIT).contains(&p.limit) {
            return Err(bad("invalid_limit", "limit: 1 to 1000"));
        }
        if p.after_seq.is_some() && p.before_seq.is_some() {
            return Err(bad(
                "cursors_exclusive",
                "after_seq and before_seq are mutually exclusive",
            ));
        }
        if p.wait_seconds > MAX_WAIT_SECONDS || (p.wait_seconds > 0 && p.after_seq.is_none()) {
            return Err(bad(
                "invalid_wait",
                "wait_seconds: 0 to 30, and only with after_seq",
            ));
        }
        Ok(p)
    }

    fn query(&self) -> AuditQuery {
        AuditQuery {
            after_seq: self.after_seq.unwrap_or(0),
            // No cursor: newest first from the tail.
            before_seq: match (self.after_seq, self.before_seq) {
                (Some(_), _) => None,
                (None, b) => Some(b.unwrap_or(u64::MAX)),
            },
            kinds: self.kinds.clone(),
            session: self.session,
            principal: self.principal,
            call: self.call,
            change: self.change,
            generation: self.generation,
            since: self.since,
            until: self.until,
            limit: self.limit,
        }
    }
}

/// The `data` keys a viewer gets, by event kind (T03 §4.4.4); default deny.
fn viewer_keys(kind: &str) -> &'static [&'static str] {
    let family = kind.split('.').next().unwrap_or_default();
    match (kind, family) {
        ("call.authorized", _) => &["effect", "risk", "reason_codes", "tool"],
        ("call.outcome", _) => &["status", "duration_ms"],
        ("model.request", _) => &["provider", "model", "status", "tokens_in", "tokens_out"],
        // A factory update: what it was and the counts, never paths or
        // the reason an overlay was dropped.
        ("generation.activated", _) => &[
            "kind",
            "decision",
            "generation",
            "ring",
            "direction",
            "source",
            "overlay",
            "conflicts",
            "conflicts_unlisted",
            "conflicts_exact",
            "rederived",
        ],
        ("session.index_rebuilt", _) => &["count", "reason", "blocks"],
        // A change request refused before it became a change (T08 §4.5):
        // the code, a Ring 0 path's ring, the taint and how many paths;
        // never the paths or the session.
        ("change.refused", _) => &["code", "ring", "tainted", "paths_count"],
        // A person pinning or unpinning (T08 §4.11): which, and which way.
        ("generation.pinned", _) => &["generation", "pinned"],
        (_, "session") => &["origin", "mode", "reason"],
        (_, "exec") => &["exit_code", "duration_ms", "profile"],
        (_, "approval" | "change" | "generation") => {
            &["kind", "decision", "generation", "ring", "direction"]
        }
        (_, "secret") => &["name"],
        _ => &[],
    }
}

/// One record as `by` may see it.
fn shaped(by: Principal, record: &AuditRecord) -> Value {
    let mut v = serde_json::to_value(record).unwrap_or(Value::Null);
    let Some(obj) = v.as_object_mut() else {
        return v;
    };
    match by {
        Principal::Harness => {
            if let Some(data) = obj.get_mut("data").and_then(Value::as_object_mut) {
                data.remove("uid");
                data.remove("peer_pid");
            }
        }
        Principal::Viewer => {
            obj.insert("summary".into(), Value::Null);
            obj.remove("prev");
            let keep = viewer_keys(&record.kind);
            let data: Map<String, Value> = record
                .data
                .as_object()
                .map(|d| {
                    d.iter()
                        .filter(|(k, _)| keep.contains(&k.as_str()))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default();
            obj.insert("data".into(), Value::Object(data));
            obj.insert("redacted".into(), Value::Bool(true));
        }
        _ => {}
    }
    v
}

/// `GET /v2/audit` for `by`: the response body. `sessions` is needed only
/// for the harness's scope: without it (the session service not started
/// yet) the harness gets 503 and everyone else is answered as usual.
///
/// # Errors
/// 400 for the query string, 403 for the scope, 503 when the store
/// cannot be read or the harness asks before the session service runs.
pub async fn query(
    by: Principal,
    raw_query: &str,
    audit: &AuditLog,
    sessions: Option<&SessionService>,
) -> Result<Value, WireError> {
    let params = AuditParams::parse(raw_query)?;
    match by {
        Principal::Operator | Principal::Host | Principal::Viewer => {}
        Principal::Harness => {
            let Some(session) = params.session else {
                return Err(forbidden(
                    "the harness reads the audit of one of its sessions: session=<id>",
                ));
            };
            // Only a session it created and that can be read; anything
            // else (someone else's, none, corrupt, unreadable) is the same
            // 403, never a hint that it exists (#226 review). A closed
            // session's log is read on the blocking pool under the session
            // service's `COLD_READS`, not on this thread (#441 review).
            let Some(sessions) = sessions else {
                return Err(WireError {
                    status: 503,
                    code: "storage_unavailable",
                    message: "the session service is not running yet: the harness's scope \
                              cannot be checked"
                        .into(),
                    details: None,
                });
            };
            if !sessions.harness_owns(session).await {
                return Err(forbidden("not a session of the harness"));
            }
        }
        _ => return Err(forbidden("this principal cannot read the audit")),
    }
    let mut q = params.query();
    let start = q.after_seq;
    let store = |e: crate::audit::AuditError| {
        WireError::from(&SessionError::Store(crate::sessions::StoreError::Audit(e)))
    };
    let mut page = audit.query(&q).await.map_err(store)?;
    // Long poll: nothing new yet, so wait for the tail to move. Not when
    // the scan bound cut the page (its cursor goes back at once), and
    // each look reads only what came after the last one: unmatched
    // records are never read twice.
    let waiting = (page.records.is_empty() && !page.scan_limit_hit && params.wait_seconds > 0)
        .then(Waiting::enter)
        .flatten();
    if waiting.is_some() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(params.wait_seconds);
        while page.records.is_empty() && !page.scan_limit_hit {
            q.after_seq = page.next_after_seq.unwrap_or(q.after_seq);
            if !audit
                .wait_after(q.after_seq, deadline)
                .await
                .map_err(store)?
            {
                break;
            }
            page = audit.query(&q).await.map_err(store)?;
        }
        if page.next_after_seq.is_none() && q.after_seq > start {
            page.next_after_seq = Some(q.after_seq);
        }
    }
    drop(waiting);
    let next = match (page.next_after_seq, page.next_before_seq) {
        (Some(a), _) => json!({"after_seq": a}),
        (_, Some(b)) => json!({"before_seq": b}),
        // An ascending page that reached the tail continues after its last
        // record, so a follower can poll from there.
        _ if q.before_seq.is_none() => page
            .records
            .last()
            .map_or(Value::Null, |r| json!({"after_seq": r.seq})),
        _ => Value::Null,
    };
    Ok(json!({
        "records": page.records.iter().map(|r| shaped(by, r)).collect::<Vec<_>>(),
        "next": next,
        "scanned_limit_hit": page.scan_limit_hit,
        "tail_seq": page.tail_seq,
    }))
}
