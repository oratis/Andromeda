//! The gateway's audit records (T05 §4.10, T05-10): `model.request` for
//! every request that passed G4, one aggregate `model.request` per minute
//! for those that did not, and `budget.exceeded` once per scope, key and
//! dimension.
//!
//! `andromedad` implements [`GatewayAudit`] over T03's audit log and gives
//! the gateway one [`AuditPipe`]. Records are queued without blocking — a
//! usage tap finishes inside a response body's `poll_frame` or `Drop` — and
//! written by tasks the pipe starts from async code. A failed write closes
//! the gateway (T05 §4.12, "rather unavailable than unaudited"). No record
//! carries request or response content, prompts, keys or tokens.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, PoisonError};
use std::time::Duration;

use andromeda_core::Principal;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::token::TokenLabel;
use crate::upstream::Outcome;
use crate::usage::{Source, Tokens};

/// How often requests that failed before G4 are summed into one record.
pub const UNAUTHENTICATED_WINDOW: Duration = Duration::from_secs(60);

/// How long one write may take before the log counts as failed: a log
/// that hangs must close the gateway as one that errs does (T04 §4.12).
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest client-chosen text (a model name, a path) a record keeps
/// (#203 review: an audit line stays small and carries no smuggled text).
pub const TEXT_BYTES: usize = 256;

/// `text` cut to [`TEXT_BYTES`] on a character boundary, marked when cut.
#[must_use]
pub fn clip(text: &str) -> String {
    if text.len() <= TEXT_BYTES {
        return text.to_owned();
    }
    let mut end = TEXT_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// One audit record (T03's `AuditEvent` without the ids the gateway does
/// not have in mode B).
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEntry {
    /// `model.request` or `budget.exceeded`, or andromedad's
    /// `token.revoke_failed` (T05 §4.6.2), recorded on the same pipe.
    pub kind: &'static str,
    pub principal: Principal,
    /// The session, in mode A (T03's `AuditEvent.session`).
    pub session: Option<andromeda_core::SessionId>,
    pub summary: String,
    pub data: Value,
}

/// The audit log could not take a record.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct AuditError(pub String);

/// What [`GatewayAudit::record`] returns.
pub type AuditFuture<'a> = Pin<Box<dyn Future<Output = Result<(), AuditError>> + Send + 'a>>;

/// The audit log, implemented by `andromedad` over T03's `AuditLog`.
pub trait GatewayAudit: Send + Sync + 'static {
    /// Appends one record; an error means it may not be written.
    fn record(&self, entry: AuditEntry) -> AuditFuture<'_>;
}

/// The gateway's way to its audit log.
pub struct AuditPipe {
    sink: Arc<dyn GatewayAudit>,
    sender: UnboundedSender<AuditEntry>,
    receiver: Mutex<Option<UnboundedReceiver<AuditEntry>>>,
    started: Once,
    failed: AtomicBool,
    failure: Mutex<Option<String>>,
    /// Requests that failed before G4 since the last aggregate record.
    unauthenticated: AtomicU64,
    /// Records queued or being written, for [`AuditPipe::drain`].
    pending: AtomicU64,
    drained: tokio::sync::Notify,
    write_timeout: Duration,
}

impl AuditPipe {
    #[must_use]
    pub fn new(sink: Arc<dyn GatewayAudit>) -> Arc<Self> {
        Self::with_write_timeout(sink, WRITE_TIMEOUT)
    }

    /// The pipe with another write timeout than [`WRITE_TIMEOUT`] (tests).
    #[must_use]
    pub fn with_write_timeout(sink: Arc<dyn GatewayAudit>, limit: Duration) -> Arc<Self> {
        let (sender, receiver) = unbounded_channel();
        Arc::new(Self {
            sink,
            sender,
            receiver: Mutex::new(Some(receiver)),
            started: Once::new(),
            failed: AtomicBool::new(false),
            failure: Mutex::new(None),
            unauthenticated: AtomicU64::new(0),
            pending: AtomicU64::new(0),
            drained: tokio::sync::Notify::new(),
            write_timeout: limit,
        })
    }

    /// Starts the writer and the minute's aggregate, once. andromedad's
    /// step 10 calls it before the gateway is built, so a start revocation
    /// that is not written is recorded at once; `Gateway::serve` and the
    /// first metered request call it again, which does nothing more. Async
    /// code on the runtime that serves requests.
    pub fn start(self: &Arc<Self>) {
        self.started.call_once(|| {
            let Some(mut receiver) = self
                .receiver
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            else {
                return;
            };
            let pipe = Arc::clone(self);
            tokio::spawn(async move {
                while let Some(entry) = receiver.recv().await {
                    let pipe = Arc::clone(&pipe);
                    // Concurrently: a log that batches its writes must not
                    // hold up the records behind this one.
                    tokio::spawn(async move {
                        let limit = pipe.write_timeout;
                        match tokio::time::timeout(limit, pipe.sink.record(entry)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => pipe.fail(error.0),
                            Err(_) => pipe
                                .fail(format!("a write took longer than {} ms", limit.as_millis())),
                        }
                        pipe.written();
                    });
                }
            });
            let pipe = Arc::downgrade(self);
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(UNAUTHENTICATED_WINDOW);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let Some(pipe) = pipe.upgrade() else { return };
                    pipe.flush_unauthenticated();
                }
            });
        });
    }

    /// Queues a record. Never blocks and never spawns: safe in `Drop`.
    pub fn send(&self, entry: AuditEntry) {
        self.pending.fetch_add(1, Ordering::SeqCst);
        if self.sender.send(entry).is_err() {
            self.fail("the audit writer has stopped".to_owned());
            self.written();
        }
    }

    fn written(&self) {
        if self.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.drained.notify_waiters();
        }
    }

    /// For a planned shutdown (`andromedad` stopping): writes the minute's
    /// aggregate, then waits up to `limit` for every queued record to be
    /// written. Whether all were. A crash loses what is still queued.
    pub async fn drain(&self, limit: Duration) -> bool {
        self.flush_unauthenticated();
        tokio::time::timeout(limit, async {
            loop {
                let notified = self.drained.notified();
                if self.pending.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }

    /// Counts one request that failed before G4 (§4.10: summed per minute).
    pub fn unauthenticated(&self) {
        self.unauthenticated.fetch_add(1, Ordering::Relaxed);
    }

    /// Writes the minute's aggregate, if any request failed before G4.
    pub fn flush_unauthenticated(&self) {
        let count = self.unauthenticated.swap(0, Ordering::Relaxed);
        if count == 0 {
            return;
        }
        self.send(AuditEntry {
            kind: "model.request",
            principal: Principal::Harness,
            session: None,
            summary: format!("{count} unauthenticated requests"),
            data: json!({
                "outcome": "unauthenticated",
                "count": count,
                "window_seconds": UNAUTHENTICATED_WINDOW.as_secs(),
            }),
        });
    }

    fn fail(&self, reason: String) {
        self.failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(reason);
        self.failed.store(true, Ordering::SeqCst);
    }

    /// Whether a failed write has closed the gateway.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    /// The first failure's message, for `doctor`.
    #[must_use]
    pub fn failure(&self) -> Option<String> {
        self.failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// What a `model.request` record says (T05 §4.10). Built by the listener
/// (refusals after G4), by `Metering` (G10–G13 refusals) and by its usage
/// tap (everything that reached the upstream side).
#[derive(Debug, Clone, Default)]
pub struct RequestAudit {
    pub request_id: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub family: Option<&'static str>,
    /// The path after the provider prefix, without the query.
    pub path: Option<String>,
    pub aux: bool,
    pub stream: bool,
    pub token_label: Option<TokenLabel>,
    /// Mode A: the session andromedad confirmed for the request, and its
    /// purpose header (as one of T02's names).
    pub session: Option<andromeda_core::SessionId>,
    /// What `X-Andromeda-Session` said, recorded in `data` only while no
    /// session is confirmed: a token cannot put a refusal into another
    /// session's records (#216 review).
    pub claimed_session: Option<String>,
    pub purpose: Option<String>,
    /// The status the client got.
    pub status: Option<u16>,
    /// `ok`, `client_aborted`, `upstream_error`, `timeout`, `stopped`,
    /// `not_sent`, `refused`.
    pub outcome: &'static str,
    pub error: Option<&'static str>,
    pub reason: Option<String>,
    pub usage: Option<(Tokens, Source)>,
    /// `None` when the model has no price (or pricing is off).
    pub cost_usd_micros: Option<u64>,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub first_byte_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub upstream_request_id: Option<String>,
    /// Who made the request: the harness, but for a probe its caller
    /// (T05 §4.10, #210 review).
    pub principal: Option<Principal>,
}

/// The JSON name of an outcome.
#[must_use]
pub fn outcome_name(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Complete => "ok",
        Outcome::NotSent => "not_sent",
        Outcome::ClientAborted => "client_aborted",
        Outcome::UpstreamError => "upstream_error",
        Outcome::TimedOut => "timeout",
        Outcome::Stopped => "stopped",
    }
}

/// The JSON name of a usage source.
#[must_use]
pub fn source_name(source: Source) -> &'static str {
    match source {
        Source::Stream => "stream",
        Source::Body => "body",
        Source::Estimated => "estimated",
        Source::ErrorStatus => "error_status",
        Source::ErrorEvent => "error_event",
        Source::NotSent => "not_sent",
    }
}

impl RequestAudit {
    /// The `model.request` record.
    #[must_use]
    pub fn entry(&self) -> AuditEntry {
        let tokens = self.usage.map(|(tokens, _)| tokens).unwrap_or_default();
        let tokens_in = tokens
            .input
            .saturating_add(tokens.cache_read)
            .saturating_add(tokens.cache_write);
        let model = self.model.as_deref().map(clip);
        let summary = format!(
            "{} {} {} in={tokens_in} out={}",
            self.provider.as_deref().unwrap_or("-"),
            model.as_deref().unwrap_or("-"),
            self.error.map_or_else(
                || self
                    .status
                    .map_or_else(|| "-".to_owned(), |s| s.to_string()),
                str::to_owned
            ),
            tokens.output
        );
        let usage = self.usage.map(|(tokens, source)| {
            json!({
                "input": tokens.input,
                "cache_read": tokens.cache_read,
                "cache_write": tokens.cache_write,
                "output": tokens.output,
                "source": source_name(source),
            })
        });
        AuditEntry {
            kind: "model.request",
            principal: self.principal.unwrap_or(Principal::Harness),
            session: self.session,
            summary,
            data: json!({
                "request_id": self.request_id,
                "provider": self.provider,
                "model": model,
                "family": self.family,
                "path": self.path.as_deref().map(clip),
                "aux": self.aux,
                "stream": self.stream,
                "attribution": if self.session.is_some() { "session" } else { "unattributed" },
                "session": self.session.map(|session| session.to_string()),
                "claimed_session": self
                    .claimed_session
                    .as_deref()
                    .filter(|_| self.session.is_none())
                    .map(clip),
                "token_label": self.token_label.map(TokenLabel::as_str),
                "purpose": self.purpose.as_deref().map(clip),
                "status": self.status,
                "outcome": self.outcome,
                "error": self.error,
                "reason": self.reason,
                "usage": usage,
                // T03 §4.4.4's viewer allowlist keeps these two.
                "tokens_in": self.usage.map(|_| tokens_in),
                "tokens_out": self.usage.map(|(tokens, _)| tokens.output),
                "cost_usd_micros": self.cost_usd_micros,
                "request_bytes": self.request_bytes,
                "response_bytes": self.response_bytes,
                "latency_ms": {"first_byte": self.first_byte_ms, "total": self.total_ms},
                "upstream_request_id": self.upstream_request_id,
            }),
        }
    }
}
