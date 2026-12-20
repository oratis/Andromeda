//! G10–G13 and G16 (T05 §4.6.3, §4.7, §4.8; T05-10): attribution, model
//! admission, the budget precheck with in-flight counts, upstream permits,
//! and the ledger.
//!
//! [`Metering`] is the listener's [`Forward`]. It runs G10–G13, hands the
//! request to the [`TappedForward`] it wraps (G14, G15, [`Upstream`] outside
//! tests) with a [`UsageTap`] of its own, and when the response ends gives
//! back the upstream permits, records the usage in the [`UsageLedger`]
//! (G16) and, once the ledger has it, the request's in-flight count.
//!
//! The tap finishes inside the body's `poll_frame` or its `Drop`, where
//! nothing may block or be spawned: it only sends the record down a
//! channel. One settling task, started with the first request, takes it
//! from there and gives each record to the ledger in a task of its own.
//!
//! Only requests without a session (mode B, §4.7) exist until T05-16
//! reads `X-Andromeda-Session`: a request that carries one is refused
//! rather than counted as unattributed, which a wrong header must never
//! achieve (§4.7).
//!
//! [`Upstream`]: crate::upstream::Upstream

mod budget;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, PoisonError, RwLock};
use std::time::Duration;

use andromeda_core::{CapabilityId, ModelPurpose, Principal, ProviderId, SessionId, Usage};
use chrono::{DateTime, Utc};
use http::{HeaderValue, Response};
use serde::Serialize;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::audit::{AuditEntry, AuditPipe, RequestAudit, WRITE_TIMEOUT, clip, outcome_name};
use crate::config::GatewayConfig;
use crate::proxy::route::RouteKind;
use crate::proxy::{Admitted, Forward, GatewayBody, Refusal, refusal_response};
use crate::registry::{Provider, Unpriced};
use crate::token::TokenLabel;
use crate::upstream::{MakeTap, Outcome, Tap, TappedForward};
use crate::usage::{Metered, Source, Tokens, UsageTap};

pub use budget::{BudgetReport, Budgets, LedgerKey, ShortTotals};
use budget::{Counts, InFlight};

/// Mode A's header (§4.7): the session a model request belongs to.
pub const SESSION_HEADER: &str = "x-andromeda-session";
/// Mode A's optional purpose header (§4.7).
pub const PURPOSE_HEADER: &str = "x-andromeda-purpose";

/// Whom a request is counted for (§4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Attribution {
    /// Mode B: no session; the token's label tells which process sent it.
    Unattributed { label: TokenLabel },
    /// Mode A: the session the harness declared, which T02 admitted the
    /// call for; its F05 origin, and the grants whose budgets it draws on
    /// (T02's charges; the session's own budget is implied).
    Session {
        session: SessionId,
        origin: Option<String>,
        grants: Vec<CapabilityId>,
    },
}

/// What `andromedad` answers for a model call in a session (§4.7 mode A):
/// T02's `evaluate_model_call` over the session's envelope, taint and use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionVerdict {
    /// Allowed. `origin` is the session's F05 origin, whose day budget
    /// applies; `grants` are T02's charges.
    Allow {
        origin: Option<String>,
        grants: Vec<CapabilityId>,
    },
    /// Refused with T02's reason code (`budget_exhausted` becomes a 429);
    /// `details` (a budget's scope, key, dimension…) go into the refusal.
    Deny {
        code: String,
        message: String,
        details: Option<serde_json::Map<String, Value>>,
    },
}

/// Why a session could not be looked up.
#[derive(Debug, Error)]
pub enum LookupError {
    /// The session is unknown, closed, not the harness's, or not one this
    /// token may name: 403 `session_invalid`.
    #[error("{0}")]
    Refused(String),
    /// andromedad could not tell (its store is unavailable): 503, never
    /// taken as an answer either way (#216 review).
    #[error("{0}")]
    Unavailable(String),
}

/// The token that names a session (§4.7): its label and id, so andromedad
/// can refuse a session this token may not name (#216 review: a heartbeat
/// run's token naming a chat session).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedBy {
    pub label: TokenLabel,
    pub token: Uuid,
}

/// The sessions, as `andromedad` (T03, T02) knows them (§4.7 mode A).
pub trait SessionLookup: Send + Sync + 'static {
    /// T02's verdict for `model` of `provider` in `session`; for a request
    /// without a model (a model list), only whether the session may make
    /// model calls, and its origin.
    ///
    /// # Errors
    /// [`LookupError::Refused`] when the session is unknown, closed, not
    /// the harness's or not one `by` may name: the request is refused as
    /// `session_invalid`, never counted without a session;
    /// [`LookupError::Unavailable`] when andromedad cannot tell (503).
    fn model_call(
        &self,
        session: SessionId,
        by: NamedBy,
        provider: &ProviderId,
        model: Option<&str>,
        purpose: Option<ModelPurpose>,
        now: DateTime<Utc>,
    ) -> Result<SessionVerdict, LookupError>;
}

/// One model request for the ledger (§4.8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelUsageRecord {
    /// When the response ended: the hour, day and month it counts in.
    pub at: DateTime<Utc>,
    /// The `x-andromeda-request-id` the client saw.
    pub request_id: Uuid,
    pub provider: ProviderId,
    /// The model the upstream saw; `None` for a request without one.
    pub model: Option<String>,
    pub attribution: Attribution,
    /// F05's origin where the gateway knows it: the session's, or
    /// `heartbeat` for a heartbeat token's requests.
    pub origin: Option<String>,
    pub usage: Usage,
    /// The four token classes and where they came from, for the audit.
    pub tokens: Tokens,
    pub source: Source,
    pub outcome: Outcome,
    /// Booked without a price (no `[[price]]` row for the model, or the
    /// price table off): `usage.cost_usd_micros` is 0 because no cost is
    /// known. The ledger counts these per hour (`unpriced_requests`, §4.11.4).
    pub unpriced: bool,
}

/// The ledger could not take a record.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct LedgerError(pub String);

/// What [`UsageLedger::record_model`] returns.
pub type LedgerFuture<'a> = Pin<Box<dyn Future<Output = Result<(), LedgerError>> + Send + 'a>>;

/// The ledger (§4.8.4), implemented by `andromedad` over T03's
/// `UsageStore`.
pub trait UsageLedger: Send + Sync + 'static {
    /// Records one request. The record must count in [`Self::totals`] by
    /// the time the future resolves (T03 counts it in memory before it
    /// writes it); an error means it may not be written.
    fn record_model(&self, record: ModelUsageRecord) -> LedgerFuture<'_>;

    /// The use so far under each key, from memory: G12's hot path.
    fn totals(&self, keys: &[LedgerKey]) -> Vec<Usage>;

    /// `GET /v2/usage`'s rows (§4.11.4): model usage in the window,
    /// grouped as asked (T03's hourly buckets).
    ///
    /// # Errors
    /// When the ledger cannot be read.
    fn query(&self, query: &UsageQuery) -> Result<Vec<UsageRow>, LedgerError>;

    /// Whether [`Self::query`] can answer by session (`by = session`, or a
    /// `session`). A ledger that does not record per-session usage says so
    /// here, and `GET /v2/usage` answers such a question 400
    /// `per_session_usage_not_recorded` without asking it (v0.2.0's kernel
    /// ledger; coordinator, 2026-12-14). No default: every ledger states
    /// it, so a new one cannot answer by session with rows it does not
    /// have (ADR 0007; Track C, #471 review).
    fn records_sessions(&self) -> bool;
}

/// What `GET /v2/usage` groups by (§4.11.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageBy {
    Provider,
    Model,
    Session,
    Day,
}

/// One `GET /v2/usage` question (§4.11.4): whole hours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageQuery {
    pub by: UsageBy,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub session: Option<andromeda_core::SessionId>,
}

/// One row of `GET /v2/usage` (§4.11.4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct UsageRow {
    /// The group: `{"provider": …}`, `{"provider", "model"}`,
    /// `{"session": …}` or `{"day": …}`.
    pub key: std::collections::BTreeMap<String, String>,
    pub requests: u64,
    /// Requests that ended in an error status or another failure. The
    /// fields below are `None` when the ledger does not record them (T03's
    /// hourly buckets hold `Usage` only): `null`, never a made-up 0
    /// (#212 review).
    pub failed: Option<u64>,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cache_read_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    /// Requests whose usage was estimated (§4.8.1).
    pub estimated_requests: Option<u64>,
    /// The priced requests' cost; the unpriced ones add 0.
    pub cost_usd_micros: u64,
    /// Requests booked without a price ([`ModelUsageRecord::unpriced`]);
    /// `None` when the ledger does not record it.
    pub unpriced_requests: Option<u64>,
}

/// The current time; tests replace it to cross a day or a month.
pub type Clock = dyn Fn() -> DateTime<Utc> + Send + Sync;

/// G10–G13 and G16 around the upstream side.
pub struct Metering {
    inner: Arc<dyn TappedForward>,
    ledger: Arc<dyn UsageLedger>,
    audit: Arc<AuditPipe>,
    /// The (scope, key, dimension) whose first refusal has been audited
    /// (§4.10: `budget.exceeded` once per window).
    exceeded: Mutex<HashSet<String>>,
    budgets: RwLock<Arc<Budgets>>,
    counts: Arc<Mutex<Counts>>,
    /// Set when the ledger fails a record: from then on new requests are
    /// refused (§4.8.4, "rather unavailable than unaudited").
    ledger_failed: Arc<LedgerHealth>,
    queue: Duration,
    global: Arc<Semaphore>,
    /// One semaphore per provider and limit: requests of two generations
    /// with different limits each use their own, so a reload that goes back
    /// and forth does not hand out a fresh set of permits each time.
    providers: Mutex<HashMap<(ProviderId, u32), Arc<Semaphore>>>,
    /// How long one ledger record may take ([`WRITE_TIMEOUT`]).
    write_timeout: Duration,
    /// Mode A (§4.7): without it a session header is refused.
    sessions: Option<Arc<dyn SessionLookup>>,
    /// `[gateway] require_session`: refuse requests without a session.
    require_session: bool,
    clock: Arc<Clock>,
    /// Finished requests on their way to the ledger.
    settled: UnboundedSender<Settled>,
    /// Taken by the settling task when the first request starts it.
    settling: Mutex<Option<UnboundedReceiver<Settled>>>,
    started: Once,
}

/// Whether the ledger has failed, and how (for `doctor`).
#[derive(Debug, Default)]
struct LedgerHealth {
    failed: AtomicBool,
    reason: Mutex<Option<String>>,
    /// Records queued or being written, for [`Metering::drain`].
    pending: std::sync::atomic::AtomicU64,
    drained: tokio::sync::Notify,
}

impl LedgerHealth {
    fn queued(&self) {
        self.pending.fetch_add(1, Ordering::SeqCst);
    }

    fn settled(&self) {
        if self.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.drained.notify_waiters();
        }
    }

    fn fail(&self, reason: String) {
        self.reason
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(reason);
        self.failed.store(true, Ordering::SeqCst);
    }

    fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }
}

/// A finished request for the ledger, with the in-flight count it gives
/// back once the ledger has it.
struct Settled {
    record: ModelUsageRecord,
    in_flight: InFlight,
}

/// What G10–G13 hand to G16.
struct Charge {
    attribution: Attribution,
    origin: Option<String>,
    /// `None` for an auxiliary request, which no budget counts (§4.6.4).
    in_flight: Option<InFlight>,
    /// The provider's and the global upstream permit (G13).
    permits: [OwnedSemaphorePermit; 2],
}

/// Whether a probe by `caller` must pass G11 as a route would. Only the
/// people and the kernel skip it (T05 §4.11.3): an allowlist, so any other
/// caller is admitted as a route (#210 re-review).
#[must_use]
pub fn probe_admits_as_route(caller: Principal) -> bool {
    !matches!(
        caller,
        Principal::Operator | Principal::Host | Principal::Kernel
    )
}

impl Metering {
    #[must_use]
    pub fn new(
        inner: Arc<dyn TappedForward>,
        ledger: Arc<dyn UsageLedger>,
        audit: Arc<AuditPipe>,
        budgets: Budgets,
        config: &GatewayConfig,
    ) -> Self {
        let (settled, settling) = unbounded_channel();
        Self {
            inner,
            ledger,
            audit,
            exceeded: Mutex::default(),
            budgets: RwLock::new(Arc::new(budgets)),
            counts: Arc::default(),
            ledger_failed: Arc::default(),
            queue: Duration::from_secs(config.queue_timeout_seconds),
            global: Arc::new(Semaphore::new(config.max_upstream_concurrency as usize)),
            providers: Mutex::default(),
            write_timeout: WRITE_TIMEOUT,
            sessions: None,
            require_session: config.require_session,
            clock: Arc::new(Utc::now),
            settled,
            settling: Mutex::new(Some(settling)),
            started: Once::new(),
        }
    }

    /// Starts the settling task, once, on the runtime that serves requests.
    fn start_settling(&self) {
        self.started.call_once(|| {
            let Some(mut settling) = self
                .settling
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            else {
                return;
            };
            let ledger = Arc::clone(&self.ledger);
            let ledger_failed = Arc::clone(&self.ledger_failed);
            let limit = self.write_timeout;
            tokio::spawn(async move {
                while let Some(Settled { record, in_flight }) = settling.recv().await {
                    let ledger = Arc::clone(&ledger);
                    let ledger_failed = Arc::clone(&ledger_failed);
                    // Concurrently: a ledger that batches its writes must
                    // not hold up the requests behind this one.
                    tokio::spawn(async move {
                        match tokio::time::timeout(limit, ledger.record_model(record)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => ledger_failed.fail(error.0),
                            // A ledger that hangs closes the gateway too.
                            Err(_) => ledger_failed.fail(format!(
                                "a record took longer than {} ms",
                                limit.as_millis()
                            )),
                        }
                        // Only now does the request leave the in-flight
                        // counts: until the ledger counts it, they do.
                        drop(in_flight);
                        ledger_failed.settled();
                    });
                }
            });
        });
    }

    /// Mode A (§4.7, T05-16): requests that name a session are judged by
    /// `andromedad`'s sessions (T02's `evaluate_model_call`).
    #[must_use]
    pub fn with_sessions(mut self, sessions: Arc<dyn SessionLookup>) -> Self {
        self.sessions = Some(sessions);
        self
    }

    /// Whether requests can be attributed to sessions (mode A, §4.7):
    /// `/v2/usage` reports it (limitation 2).
    #[must_use]
    pub fn attributes_sessions(&self) -> bool {
        self.sessions.is_some()
    }

    /// Another ledger write timeout than [`WRITE_TIMEOUT`] (tests).
    #[must_use]
    pub fn with_write_timeout(mut self, limit: Duration) -> Self {
        self.write_timeout = limit;
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Installs the budgets of a new generation; requests already admitted
    /// keep their in-flight counts.
    pub fn set_budgets(&self, budgets: Budgets) {
        *self.budgets.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(budgets);
    }

    /// Drops what a revoked token used of its own budget (`andromedad`
    /// calls it when a heartbeat run's token is revoked).
    pub fn forget_token(&self, id: Uuid) {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .forget_token(id);
    }

    /// For a planned shutdown: waits up to `limit` for every finished
    /// request to reach the ledger. Whether all did. A crash loses what is
    /// still queued (T05 §4.8.4 现状).
    pub async fn drain(&self, limit: Duration) -> bool {
        let health = &self.ledger_failed;
        tokio::time::timeout(limit, async {
            loop {
                let notified = health.drained.notified();
                if health.pending.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }

    /// The global budgets with a limit, their use (the ledger's totals and
    /// the requests in flight) and when they reset: `GET /v2/usage`'s
    /// `budgets` (§4.11.4).
    ///
    /// # Errors
    /// [`ShortTotals`] when the ledger answers fewer totals than
    /// asked.
    pub fn budget_report(&self, now: DateTime<Utc>) -> Result<Vec<BudgetReport>, ShortTotals> {
        let budgets = Arc::clone(&self.budgets.read().unwrap_or_else(PoisonError::into_inner));
        budget::report(&budgets, &self.counts, self.ledger.as_ref(), now)
    }

    /// `GET /v2/usage`'s rows; only the ledger's reading side is shown.
    ///
    /// # Errors
    /// When the ledger cannot be read.
    pub fn usage_rows(&self, query: &UsageQuery) -> Result<Vec<UsageRow>, LedgerError> {
        self.ledger.query(query)
    }

    /// Whether the ledger can answer usage by session
    /// ([`UsageLedger::records_sessions`]).
    #[must_use]
    pub fn records_sessions(&self) -> bool {
        self.ledger.records_sessions()
    }

    /// Whether a ledger failure has closed the gateway.
    #[must_use]
    pub fn ledger_failed(&self) -> bool {
        self.ledger_failed.failed()
    }

    /// The first ledger failure's message, for `doctor` and the posture
    /// report.
    #[must_use]
    pub fn ledger_failure(&self) -> Option<String> {
        self.ledger_failed
            .reason
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// A provider probe (T05 §4.11.3, T05-12), metered as an unattributed
    /// request: budgets (G12), permits (G13), the ledger and the audit as
    /// for any request, but no route admission (G11), since `keys add`
    /// and T08's route check probe models no route names yet.
    pub async fn probe(&self, admitted: Admitted, caller: Principal) -> Response<GatewayBody> {
        self.meter_as(admitted, Some(caller)).await
    }

    async fn meter(&self, admitted: Admitted) -> Response<GatewayBody> {
        self.meter_as(admitted, None).await
    }

    /// `probe` is the caller of a probe; `None` for LISA's requests.
    async fn meter_as(
        &self,
        admitted: Admitted,
        probe: Option<Principal>,
    ) -> Response<GatewayBody> {
        self.start_settling();
        self.audit.start();
        let request_id = Uuid::new_v4();
        // A client that leaves while queued (G13) is audited too (#203
        // review): every request past G4 has its `model.request`.
        // The session andromedad confirmed, allowed or refused: only that
        // one is audited as the request's session, also when the gateway
        // refuses it afterwards (G12, G13) or the client leaves while
        // queued (#216 review).
        let confirming = Arc::new(Mutex::new(None));
        let mut abandoned = Abandoned {
            audit: Arc::clone(&self.audit),
            request: Some(audit_of(&admitted, request_id, probe)),
            confirmed: Arc::clone(&confirming),
        };
        let admitted_now = self.admit(&admitted, probe, &confirming).await;
        abandoned.request = None;
        let confirmed = *confirming.lock().unwrap_or_else(PoisonError::into_inner);
        match admitted_now {
            Ok(charge) => self.send(admitted, request_id, charge, probe).await,
            Err(refusal) => {
                let mut audit = audit_of(&admitted, request_id, probe);
                audit.session = confirmed;
                audit.status = Some(refusal.status);
                audit.outcome = "refused";
                audit.error = Some(refusal.code);
                // T02's reason code rides in the details (it is not static).
                audit.reason = refusal.reason.map(str::to_owned).or_else(|| {
                    refusal
                        .details
                        .as_ref()
                        .and_then(|details| details.get("reason"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                });
                self.audit.send(audit.entry());
                // An unpriced model is not a used-up budget (#203 review).
                if refusal.code == "budget_exhausted" && refusal.reason != Some("unpriced_model") {
                    self.budget_exceeded(&admitted, &refusal, confirmed);
                }
                let mut response = refusal_response(&refusal, Some(admitted.provider.family));
                if let Ok(value) = HeaderValue::from_str(&request_id.to_string()) {
                    response
                        .headers_mut()
                        .insert("x-andromeda-request-id", value);
                }
                response
            }
        }
    }

    /// `budget.exceeded` (§4.10), the first time a (scope, key, dimension)
    /// refuses a request.
    fn budget_exceeded(&self, admitted: &Admitted, refusal: &Refusal, session: Option<SessionId>) {
        let Some(details) = &refusal.details else {
            return;
        };
        let text = |name: &str| details.get(name).and_then(Value::as_str).unwrap_or("");
        // The session too: T02's refusals may carry no scope or key, and
        // then every session's would share one entry (#216 review).
        let seen = format!(
            "{}/{}/{}/{}/{}",
            session
                .map(|session| session.to_string())
                .unwrap_or_default(),
            text("scope"),
            text("origin"),
            text("key"),
            text("dimension")
        );
        {
            let mut exceeded = self.exceeded.lock().unwrap_or_else(PoisonError::into_inner);
            // Keys name their window, so old ones only take room.
            if exceeded.len() >= 4096 {
                exceeded.clear();
            }
            if !exceeded.insert(seen) {
                return;
            }
        }
        let mut data = details.clone();
        data.insert("provider".to_owned(), json!(admitted.provider.id.as_str()));
        data.insert(
            "model".to_owned(),
            json!(admitted.prepared.model.as_deref().map(clip)),
        );
        data.insert(
            "session".to_owned(),
            json!(session.map(|session| session.to_string())),
        );
        self.audit.send(AuditEntry {
            kind: "budget.exceeded",
            principal: andromeda_core::Principal::Harness,
            session,
            summary: format!(
                "{} {} {} used up",
                text("scope"),
                text("key"),
                text("dimension")
            ),
            data: Value::Object(data),
        });
    }

    /// G10–G13. A probe skips G10 (it is unattributed); G11 (route
    /// admission) only for the operator, the host and the kernel, whose
    /// probes (`keys add`, T08's `model.route` check) ask about models no
    /// route names yet. The harness's probes are admitted like its requests
    /// (#210 review).
    async fn admit(
        &self,
        admitted: &Admitted,
        probe: Option<Principal>,
        confirmed: &Mutex<Option<SessionId>>,
    ) -> Result<Charge, Refusal> {
        if self.audit.failed() {
            // 503 as for every audited operation (T04 §4.12).
            return Err(Refusal::new(
                503,
                "storage_unavailable",
                "the audit log failed; the gateway takes no requests until andromedad restarts",
            )
            .with_reason("audit_unavailable"));
        }
        if self.ledger_failed() {
            return Err(Refusal::new(
                503,
                "storage_unavailable",
                "the usage ledger failed; the gateway takes no requests until andromedad restarts",
            )
            .with_reason("ledger_unavailable"));
        }
        let attribution = if let Some(caller) = probe {
            if probe_admits_as_route(caller) {
                admit_model(admitted)?;
            }
            Attribution::Unattributed {
                label: admitted.token.label,
            }
        } else {
            self.attribute(admitted, confirmed)?
        };
        let origin = match &attribution {
            Attribution::Session { origin, .. } => origin.clone(),
            Attribution::Unattributed { .. } => {
                budget::origin_of(&admitted.token).map(str::to_owned)
            }
        };
        let in_flight = if admitted.target.kind == RouteKind::Auxiliary {
            None
        } else {
            Some(self.precheck(admitted, &attribution, origin.as_deref())?)
        };
        let permits = self.permits(&admitted.provider).await?;
        Ok(Charge {
            attribution,
            origin,
            in_flight,
            permits,
        })
    }

    /// G12.
    fn precheck(
        &self,
        admitted: &Admitted,
        attribution: &Attribution,
        origin: Option<&str>,
    ) -> Result<InFlight, Refusal> {
        let now = (self.clock)();
        let budgets = Arc::clone(&self.budgets.read().unwrap_or_else(PoisonError::into_inner));
        let scopes = budget::scopes(&budgets, attribution, origin, &admitted.token, now);
        let pricing = admitted.models.providers().pricing();
        let model = admitted.prepared.model.as_deref();
        let priced = pricing.enabled
            && model.is_some_and(|model| pricing.price_for(&admitted.provider.id, model).is_some());
        if !priced
            && pricing.unpriced == Unpriced::Deny
            && let Some(scope) = budget::cost_limited(&scopes)
        {
            return Err(budget::unpriced(
                scope,
                admitted.provider.id.as_str(),
                model,
            ));
        }
        budget::precheck(&self.counts, self.ledger.as_ref(), &scopes, now)
    }

    /// G13: the provider's permit, then the global one, within the queue
    /// time. In that order, a provider at its limit holds no global permit
    /// while it waits.
    async fn permits(&self, provider: &Provider) -> Result<[OwnedSemaphorePermit; 2], Refusal> {
        let own = self.provider_permits(provider);
        let global = Arc::clone(&self.global);
        let wait = async move {
            let own = own.acquire_owned().await.ok()?;
            let global = global.acquire_owned().await.ok()?;
            Some([own, global])
        };
        match tokio::time::timeout(self.queue, wait).await {
            Ok(Some(permits)) => Ok(permits),
            _ => Err(Refusal::new(
                503,
                "gateway_busy",
                format!(
                    "too many requests to {} are in flight; try again",
                    provider.id
                ),
            )),
        }
    }

    /// The provider's semaphore for its current limit. A new limit (a new
    /// generation) gets its own; requests of the old one finish on theirs.
    fn provider_permits(&self, provider: &Provider) -> Arc<Semaphore> {
        let limit = provider.limits.max_concurrency;
        let mut providers = self
            .providers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            providers
                .entry((provider.id.clone(), limit))
                .or_insert_with(|| Arc::new(Semaphore::new(limit as usize))),
        )
    }

    /// G14–G16.
    async fn send(
        &self,
        admitted: Admitted,
        request_id: Uuid,
        charge: Charge,
        probe: Option<Principal>,
    ) -> Response<GatewayBody> {
        let models = Arc::clone(&admitted.models);
        let mut request = audit_of(&admitted, request_id, probe);
        if let Attribution::Session { session, .. } = &charge.attribution {
            request.session = Some(*session);
        }
        let settle = Settle {
            request_id,
            provider: admitted.provider.id.clone(),
            model: admitted.prepared.model.clone(),
            charge,
            settled: self.settled.clone(),
            ledger_failed: Arc::clone(&self.ledger_failed),
            clock: Arc::clone(&self.clock),
            audit: Arc::clone(&self.audit),
            request,
        };
        let make_tap: MakeTap = Box::new(move |request| {
            Box::new(UsageTap::for_request(
                request,
                models.providers().pricing(),
                Box::new(move |metered| settle.run(metered)),
            )) as Box<dyn Tap>
        });
        self.inner
            .forward_tapped(admitted, request_id.to_string(), make_tap)
            .await
    }
}

impl Forward for Metering {
    fn forward(
        &self,
        request: Admitted,
    ) -> Pin<Box<dyn Future<Output = Response<GatewayBody>> + Send + '_>> {
        Box::pin(self.meter(request))
    }
}

/// G16 for one request, run by its usage tap when the response ends.
struct Settle {
    request_id: Uuid,
    provider: ProviderId,
    model: Option<String>,
    charge: Charge,
    settled: UnboundedSender<Settled>,
    ledger_failed: Arc<LedgerHealth>,
    clock: Arc<Clock>,
    audit: Arc<AuditPipe>,
    /// What the audit knows from the request.
    request: RequestAudit,
}

impl Settle {
    fn run(self, metered: Metered) {
        let Charge {
            attribution,
            origin,
            in_flight,
            permits,
        } = self.charge;
        // The upstream is done with: its permits go back at once.
        drop(permits);
        let mut audit = self.request;
        let exchange = &metered.exchange;
        audit.status = exchange.gateway_status.or(metered.status);
        // The provider answered, but the client got the gateway's error.
        audit.outcome = if exchange.error.is_some() && metered.outcome == Outcome::Complete {
            "refused"
        } else {
            outcome_name(metered.outcome)
        };
        audit.error = exchange.error;
        audit.reason = exchange.reason.map(str::to_owned);
        audit.usage = metered
            .chargeable()
            .then_some((metered.tokens, metered.source));
        audit.cost_usd_micros = exchange.priced.then_some(metered.usage.cost_usd_micros);
        audit.response_bytes = exchange.response_bytes;
        audit.first_byte_ms = exchange.first_byte_ms;
        audit.total_ms = Some(exchange.total_ms);
        audit
            .upstream_request_id
            .clone_from(&exchange.upstream_request_id);
        // Never blocks, never spawns: this may run in a `Drop`.
        self.audit.send(audit.entry());
        // Nothing sent, or auxiliary: nothing to charge (§4.8.3, §4.6.4).
        let Some(in_flight) = in_flight else { return };
        if !metered.chargeable() {
            return;
        }
        in_flight.settle_token(&metered.usage);
        let unpriced = !metered.exchange.priced;
        let record = ModelUsageRecord {
            at: (self.clock)(),
            request_id: self.request_id,
            provider: self.provider,
            model: self.model,
            attribution,
            origin,
            usage: metered.usage,
            tokens: metered.tokens,
            source: metered.source,
            outcome: metered.outcome,
            unpriced,
        };
        // Never blocks, never spawns: this may run in a `Drop`.
        self.ledger_failed.queued();
        if self.settled.send(Settled { record, in_flight }).is_err() {
            self.ledger_failed.settled();
            // The settling task is gone (the runtime is shutting down): the
            // record cannot reach the ledger.
            self.ledger_failed
                .fail("the settling task has stopped".to_owned());
        }
    }
}

/// Audits a request whose client left during G10–G13 (the future was
/// dropped): `client_aborted`, nothing sent. Disarmed once admission ends.
struct Abandoned {
    audit: Arc<AuditPipe>,
    request: Option<RequestAudit>,
    /// The session andromedad confirmed before the client left, if any.
    confirmed: Arc<Mutex<Option<SessionId>>>,
}

impl Drop for Abandoned {
    fn drop(&mut self) {
        if let Some(mut request) = self.request.take() {
            request.outcome = "client_aborted";
            request.session = *self
                .confirmed
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.audit.send(request.entry());
        }
    }
}

/// What the audit knows of a request before it is answered.
fn audit_of(admitted: &Admitted, request_id: Uuid, probe: Option<Principal>) -> RequestAudit {
    RequestAudit {
        principal: probe,
        request_id: Some(request_id.to_string()),
        provider: Some(admitted.provider.id.to_string()),
        model: admitted.prepared.model.clone(),
        family: Some(admitted.provider.family.as_str()),
        path: Some(admitted.target.suffix.clone()),
        aux: admitted.target.kind == RouteKind::Auxiliary,
        stream: admitted.prepared.stream,
        token_label: Some(admitted.token.label),
        // Set once andromedad has confirmed the session; until then the
        // header is only what was claimed (#216 review).
        session: None,
        claimed_session: admitted
            .headers
            .get(SESSION_HEADER)
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned()),
        // A purpose is audited only as one of T02's names.
        purpose: admitted
            .headers
            .get(PURPOSE_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|text| serde_json::from_value::<ModelPurpose>(json!(text.trim())).ok())
            .and_then(|purpose| serde_json::to_value(purpose).ok())
            .and_then(|value| value.as_str().map(str::to_owned)),
        request_bytes: admitted.prepared.body.len() as u64,
        ..RequestAudit::default()
    }
}

impl Metering {
    /// G10 and G11 (§4.7). Without a session header: mode B, unless
    /// `require_session`, and the routes' whitelist. With one: mode A, the
    /// provider's own whitelist and T02's verdict for the session. A header
    /// that names no valid session is refused, never taken as "no session":
    /// that would let a wrong header slip past the session's budget.
    fn attribute(
        &self,
        admitted: &Admitted,
        confirmed: &Mutex<Option<SessionId>>,
    ) -> Result<Attribution, Refusal> {
        let Some(header) = admitted.headers.get(SESSION_HEADER) else {
            if self.require_session {
                return Err(Refusal::new(
                    403,
                    "forbidden",
                    "model requests must name their session (X-Andromeda-Session)",
                )
                .with_reason("session_required"));
            }
            admit_model(admitted)?;
            return Ok(Attribution::Unattributed {
                label: admitted.token.label,
            });
        };
        let invalid = |message: String| {
            Refusal::new(403, "forbidden", message).with_reason("session_invalid")
        };
        let Some(sessions) = &self.sessions else {
            return Err(invalid(
                "this gateway does not attribute requests to sessions; send the request without X-Andromeda-Session"
                    .to_owned(),
            ));
        };
        let session: SessionId = header
            .to_str()
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .ok_or_else(|| invalid("X-Andromeda-Session is not a session id".to_owned()))?;
        let purpose = match admitted.headers.get(PURPOSE_HEADER) {
            None => None,
            Some(value) => Some(
                value
                    .to_str()
                    .ok()
                    .and_then(|text| {
                        serde_json::from_value::<ModelPurpose>(json!(text.trim())).ok()
                    })
                    .ok_or_else(|| {
                        Refusal::bad_request(
                            "purpose",
                            "X-Andromeda-Purpose is not a model purpose",
                        )
                    })?,
            ),
        };
        let provider = &admitted.provider;
        let model = admitted.prepared.model.as_deref();
        if let Some(model) = model
            && !provider.allows_model(model)
        {
            return Err(Refusal::new(
                403,
                "forbidden",
                format!(
                    "model \"{}\" is not one provider \"{}\" serves",
                    clip(model),
                    provider.id
                ),
            )
            .with_reason("model_not_allowed"));
        }
        let by = NamedBy {
            label: admitted.token.label,
            token: admitted.token.id,
        };
        let answer = sessions.model_call(session, by, &provider.id, model, purpose, (self.clock)());
        judged(admitted, session, answer, confirmed)
    }
}

/// T02's answer for `session` (G10–G11, mode A): the attribution, or the
/// refusal. A session T02 judged is `confirmed`, allowed or refused.
fn judged(
    admitted: &Admitted,
    session: SessionId,
    answer: Result<SessionVerdict, LookupError>,
    confirmed: &Mutex<Option<SessionId>>,
) -> Result<Attribution, Refusal> {
    let confirm = || *confirmed.lock().unwrap_or_else(PoisonError::into_inner) = Some(session);
    let invalid =
        |message: String| Refusal::new(403, "forbidden", message).with_reason("session_invalid");
    match answer {
        Err(LookupError::Refused(error)) => Err(invalid(format!(
            "session {session} cannot make model calls: {error}"
        ))),
        Err(LookupError::Unavailable(error)) => Err(Refusal::new(
            503,
            "storage_unavailable",
            format!("andromedad cannot look up session {session}: {error}"),
        )
        .with_reason("session_lookup")),
        // A token with its own origin (a heartbeat run's) names only a
        // session of that origin, so its origin's budget always applies
        // (#216 review); andromedad's check of the token is the other
        // half.
        Ok(SessionVerdict::Allow { origin, .. })
            if budget::origin_of(&admitted.token)
                .is_some_and(|own| origin.as_deref() != Some(own)) =>
        {
            Err(invalid(format!(
                "a {} token can name only a session of origin {}",
                admitted.token.label.as_str(),
                budget::origin_of(&admitted.token).unwrap_or_default()
            )))
        }
        Ok(SessionVerdict::Allow { origin, grants }) => {
            confirm();
            Ok(Attribution::Session {
                session,
                origin,
                grants,
            })
        }
        Ok(SessionVerdict::Deny {
            code,
            message,
            details,
        }) => {
            let mut details = details.unwrap_or_default();
            let refused = if code == "budget_exhausted" {
                Refusal::new(429, "budget_exhausted", message)
            } else {
                Refusal::new(403, "forbidden", message)
            };
            details.insert("reason".to_owned(), Value::String(code));
            confirm();
            Err(refused.with_details(details))
        }
    }
}

/// G11 without a session (§4.7 mode B): the provider's own whitelist and
/// the routes' (routes ∪ fallback ∪ allow). A request without a model
/// (a model list) has nothing to admit.
fn admit_model(admitted: &Admitted) -> Result<(), Refusal> {
    let Some(model) = admitted.prepared.model.as_deref() else {
        return Ok(());
    };
    let routes = admitted.models.routes();
    if routes.is_empty() {
        return Err(Refusal::new(
            403,
            "forbidden",
            "no model route is configured. Operator: run \"andromeda setup\" to choose a default model.",
        )
        .with_reason("no_routes"));
    }
    let provider = &admitted.provider;
    if !provider.allows_model(model) || !routes.admits(&provider.id, model) {
        return Err(Refusal::new(
            403,
            "forbidden",
            format!(
                "model \"{}\" is not allowed for provider \"{}\" by the current routes.",
                clip(model),
                provider.id
            ),
        )
        .with_reason("model_not_routed"));
    }
    Ok(())
}
