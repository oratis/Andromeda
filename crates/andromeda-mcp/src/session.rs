//! Which session a tool call belongs to (T09 §4.3, T09-3).
//!
//! 1. **Claim**: the gate's `PreToolUse` hook already authorized this exact
//!    call (same tool, same input digest) before LISA ran the tool, so the
//!    server claims it: `POST /v2/sessions/claim`. A 404 is retried once
//!    after 200 ms (the hook and the tool race by a few milliseconds).
//! 2. **`ANDROMEDA_SESSION`**: a single-session LISA process (heartbeat,
//!    one-shot prompt, channel) names its session; the tool then authorizes
//!    itself in it.
//! 3. Otherwise `session_unresolved`: typically a sub-agent, whose tool
//!    calls no hook sees (T11 F3).
//!
//! With `ANDROMEDA_SESSION` set the claim is scoped to that session, and an
//! answer naming another session is not taken (T11 §12 item 17): a call
//! never borrows another session's authorization.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use andromeda_core::encoding::{canonical_json, hex};
use andromeda_core::{CallId, SessionId};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::Method;
use crate::result::ToolError;
use crate::server::CallContext;

/// How long a self-authorized call is reused for the same input (T09 §4.3).
pub const CALL_REUSE: Duration = Duration::from_secs(15 * 60);
/// Most remembered calls; the oldest is forgotten first.
const MAX_REMEMBERED_CALLS: usize = 256;
/// Wait before the one retry of a claim that found nothing.
const CLAIM_RETRY: Duration = Duration::from_millis(200);

/// `sha256_hex(canonical_json(arguments))`: the same function as the gate's
/// (T11 §4.5.2 step 6), so the claim matches the hook's authorization.
#[must_use]
pub fn input_digest(arguments: &Value) -> String {
    hex::encode(&Sha256::digest(
        canonical_json::to_string(arguments).as_bytes(),
    ))
}

/// The session of a tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// The hook authorized exactly this call; `call` is that authorization.
    Claimed { session: SessionId, call: CallId },
    /// `ANDROMEDA_SESSION`: the tool authorizes itself in this session.
    Configured { session: SessionId },
}

impl CallContext<'_> {
    /// Resolves the session of a call of `tool` (its bare name, for example
    /// `andromeda_exec`) with `arguments` (T09 §4.3).
    ///
    /// # Errors
    /// `session_unresolved` when neither a claim nor `ANDROMEDA_SESSION`
    /// gives a session; the request's own error when the daemon fails; and
    /// `internal_error` for a claim answer that is not well formed.
    pub fn resolve_session(&self, tool: &str, arguments: &Value) -> Result<Resolution, ToolError> {
        let configured = self
            .config
            .session
            .as_deref()
            .map(|text| {
                text.parse::<SessionId>().map_err(|_| {
                    ToolError::new(
                        "session_unresolved",
                        format!("ANDROMEDA_SESSION {text:?} is not a session id"),
                    )
                })
            })
            .transpose()?;
        let mut body = json!({"match": {
            "tool": format!("mcp__andromeda__{tool}"),
            "input_digest": input_digest(arguments),
        }});
        if let Some(session) = configured {
            body["session"] = json!(session.to_string());
        }
        for attempt in 0..2 {
            match self.request(Method::Post, "/v2/sessions/claim", Some(&body)) {
                Ok(answer) => {
                    if let Some(claimed) = claimed(&answer, configured)? {
                        return Ok(claimed);
                    }
                    break;
                }
                Err(error) if error.code == "not_found" => {
                    if attempt == 0 && !self.wait(CLAIM_RETRY) {
                        return Err(ToolError::new("timeout_local", "cancelled"));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        configured
            .map(|session| Resolution::Configured { session })
            .ok_or_else(|| {
                ToolError::new(
                    "session_unresolved",
                    "no Andromeda session: the hook did not authorize this call and the process \
                     names no session",
                )
            })
    }

    /// Sleeps `duration` unless the call is cancelled first; returns whether
    /// it slept to the end.
    fn wait(&self, duration: Duration) -> bool {
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            if self.cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }
}

/// A claim answer: `Some` when it names a call this process may use.
fn claimed(answer: &Value, configured: Option<SessionId>) -> Result<Option<Resolution>, ToolError> {
    let malformed = || ToolError::new("internal_error", "the claim answer is malformed");
    let session: SessionId = answer
        .get("session")
        .and_then(Value::as_str)
        .and_then(|text| text.parse().ok())
        .ok_or_else(malformed)?;
    let call = match answer.get("call") {
        None | Some(Value::Null) => return Ok(None),
        Some(call) => call
            .as_str()
            .and_then(|text| text.parse::<CallId>().ok())
            .ok_or_else(malformed)?,
    };
    if configured.is_some_and(|configured| configured != session) {
        return Ok(None);
    }
    Ok(Some(Resolution::Claimed { session, call }))
}

/// Calls of self-authorized tools, remembered per session and input for
/// [`CALL_REUSE`]: when the model retries the same input (for example after
/// a pending confirmation), the same `call` is sent again, so the kernel
/// finds the approval and does not report a conflict (T03 §4.8).
#[derive(Debug, Default)]
pub(crate) struct CallTable(Mutex<HashMap<String, (CallId, Instant)>>);

impl CallTable {
    /// The call for `digest` in `session`: the remembered one if it is
    /// fresh, else a new one, remembered from `now`.
    pub(crate) fn call_for(&self, session: SessionId, digest: &str, now: Instant) -> CallId {
        let key = format!("{session}/{digest}");
        let mut table = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        table.retain(|_, (_, at)| now.saturating_duration_since(*at) < CALL_REUSE);
        if let Some((call, _)) = table.get(&key) {
            return *call;
        }
        if table.len() >= MAX_REMEMBERED_CALLS
            && let Some(oldest) = table
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(key, _)| key.clone())
        {
            table.remove(&oldest);
        }
        let call = CallId::new();
        table.insert(key, (call, now));
        call
    }

    /// Forgets the call for `digest` in `session` (it ran; the next identical
    /// input is a new call).
    pub(crate) fn forget(&self, session: SessionId, digest: &str) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&format!("{session}/{digest}"));
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::server::Config;
    use crate::{ApiError, ControlApi};

    const SESSION: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";
    const OTHER: &str = "1f1f1f1f-2222-4333-8444-555555555555";
    const CALL: &str = "c41d0e77-5b1a-4a8e-9f63-2b7f1d0a9e45";

    /// Answers claims from a script, logging the bodies.
    struct Claims {
        answers: Mutex<VecDeque<Result<Value, ApiError>>>,
        bodies: Mutex<Vec<Value>>,
    }

    impl ControlApi for Claims {
        fn request(&self, _: Method, path: &str, body: Option<&Value>) -> Result<Value, ApiError> {
            assert_eq!(path, "/v2/sessions/claim");
            self.bodies.lock().unwrap().push(body.cloned().unwrap());
            self.answers.lock().unwrap().pop_front().unwrap()
        }
    }

    fn not_found() -> Result<Value, ApiError> {
        Err(ApiError {
            status: Some(404),
            code: Some("not_found".into()),
            message: "no call".into(),
            details: None,
        })
    }

    fn resolve(
        session: Option<&str>,
        answers: Vec<Result<Value, ApiError>>,
    ) -> (Result<Resolution, ToolError>, Vec<Value>) {
        let api = Claims {
            answers: Mutex::new(answers.into()),
            bodies: Mutex::default(),
        };
        let config = Config {
            version: "0.2.0".into(),
            session: session.map(str::to_owned),
            tokens: Vec::new(),
            tools: Vec::new(),
        };
        let cancelled = AtomicBool::new(false);
        let calls = CallTable::default();
        let context = CallContext::new(&api, &config, "2025-06-18", &cancelled, &calls);
        let outcome = context.resolve_session("andromeda_exec", &json!({"argv": ["ls"]}));
        (outcome, api.bodies.into_inner().unwrap())
    }

    /// The digest is the gate's: SHA-256 of the canonical JSON.
    #[test]
    fn the_digest_is_sha256_of_canonical_json() {
        assert_eq!(
            input_digest(&json!({})),
            "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );
        assert_eq!(
            input_digest(&json!({"b": 1, "a": [1, 2]})),
            input_digest(&serde_json::from_str("{ \"a\" : [1,2], \"b\":1 }").unwrap())
        );
    }

    #[test]
    fn a_claimed_call_is_used_as_is() {
        let (outcome, bodies) = resolve(
            None,
            vec![Ok(
                json!({"session": SESSION, "call": CALL, "client_ref": "lisa:s1"}),
            )],
        );
        assert_eq!(
            outcome.unwrap(),
            Resolution::Claimed {
                session: SESSION.parse().unwrap(),
                call: CALL.parse().unwrap()
            }
        );
        assert_eq!(
            bodies,
            [
                json!({"match": {"tool": "mcp__andromeda__andromeda_exec", "input_digest": input_digest(&json!({"argv": ["ls"]}))}})
            ]
        );
    }

    /// A 404 is retried once; then the configured session is used.
    #[test]
    fn a_missing_claim_falls_back_to_the_configured_session() {
        let (outcome, bodies) = resolve(Some(SESSION), vec![not_found(), not_found()]);
        assert_eq!(
            outcome.unwrap(),
            Resolution::Configured {
                session: SESSION.parse().unwrap()
            }
        );
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0]["session"], SESSION, "scoped to the session");

        let (outcome, bodies) = resolve(
            None,
            vec![not_found(), Ok(json!({"session": SESSION, "call": CALL}))],
        );
        assert!(matches!(outcome.unwrap(), Resolution::Claimed { .. }));
        assert_eq!(bodies.len(), 2, "the hook won the race on the retry");
    }

    #[test]
    fn without_a_claim_or_a_session_the_call_is_unresolved() {
        let (outcome, _) = resolve(None, vec![not_found(), not_found()]);
        assert_eq!(outcome.unwrap_err().code, "session_unresolved");
        let (outcome, _) = resolve(Some("not-a-uuid"), vec![]);
        assert_eq!(outcome.unwrap_err().code, "session_unresolved");
    }

    /// Adversarial: a claim answer naming another session is not taken when
    /// this process has its own session; a malformed answer is an error.
    #[test]
    fn another_sessions_claim_is_not_taken() {
        let (outcome, _) = resolve(
            Some(SESSION),
            vec![Ok(json!({"session": OTHER, "call": CALL}))],
        );
        assert_eq!(
            outcome.unwrap(),
            Resolution::Configured {
                session: SESSION.parse().unwrap()
            }
        );
        let (outcome, _) = resolve(None, vec![Ok(json!({"session": SESSION, "call": 7}))]);
        assert_eq!(outcome.unwrap_err().code, "internal_error");
        let (outcome, _) = resolve(
            Some(SESSION),
            vec![Ok(json!({"session": SESSION, "call": null}))],
        );
        assert!(matches!(outcome.unwrap(), Resolution::Configured { .. }));
    }

    #[test]
    fn daemon_failures_are_returned() {
        let (outcome, _) = resolve(
            Some(SESSION),
            vec![Err(ApiError {
                status: Some(503),
                code: Some("stopped".into()),
                message: "stopped".into(),
                details: None,
            })],
        );
        assert_eq!(outcome.unwrap_err().code, "stopped");
    }

    #[test]
    fn tools_reach_the_table_through_the_context() {
        let api = Claims {
            answers: Mutex::default(),
            bodies: Mutex::default(),
        };
        let config = Config {
            version: "0.2.0".into(),
            session: None,
            tokens: Vec::new(),
            tools: Vec::new(),
        };
        let cancelled = AtomicBool::new(false);
        let calls = CallTable::default();
        let context = CallContext::new(&api, &config, "2025-06-18", &cancelled, &calls);
        let session: SessionId = SESSION.parse().unwrap();
        let input = json!({"argv": ["make"]});
        let first = context.call_for(session, &input);
        assert_eq!(context.call_for(session, &input), first);
        context.forget_call(session, &input);
        assert_ne!(context.call_for(session, &input), first);
    }

    /// T09 §4.3: the same input in the same session reuses its call for 15
    /// minutes; other inputs, other sessions and later calls get new ones.
    #[test]
    fn calls_are_reused_for_the_same_input_for_15_minutes() {
        let table = CallTable::default();
        let session: SessionId = SESSION.parse().unwrap();
        let other: SessionId = OTHER.parse().unwrap();
        let start = Instant::now();
        let first = table.call_for(session, "d1", start);
        assert_eq!(
            table.call_for(session, "d1", start + Duration::from_secs(60)),
            first
        );
        assert_ne!(table.call_for(session, "d2", start), first);
        assert_ne!(table.call_for(other, "d1", start), first);
        assert_ne!(
            table.call_for(session, "d1", start + CALL_REUSE),
            first,
            "expired"
        );
        let again = table.call_for(session, "d3", start);
        table.forget(session, "d3");
        assert_ne!(table.call_for(session, "d3", start), again);
        // Bounded: the oldest entries go first.
        for n in 0..MAX_REMEMBERED_CALLS + 10 {
            table.call_for(
                session,
                &format!("n{n}"),
                start + Duration::from_millis(n as u64),
            );
        }
        assert!(table.0.lock().unwrap().len() <= MAX_REMEMBERED_CALLS);
    }
}
