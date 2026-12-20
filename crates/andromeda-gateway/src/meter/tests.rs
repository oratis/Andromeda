use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;

use andromeda_core::Budget;
use bytes::Bytes;
use chrono::TimeZone as _;
use http_body_util::{BodyExt as _, Empty};
use serde_json::{Value, json};
use tokio::sync::Notify;

use super::*;
use crate::audit::{AuditEntry, AuditError, AuditFuture, GatewayAudit};
use crate::proxy::body::prepare;
use crate::proxy::route::parse_target;
use crate::registry::{BUILTIN_PROVIDERS, CompiledModels, compile_models};
use crate::secrets::SecretIndex;
use crate::token::TokenMatch;
use crate::upstream::TapRequest;
use crate::usage::RequestFacts;

/// 30 seconds before a new day and a new month.
fn new_years_eve() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 31, 23, 59, 30).unwrap()
}

fn models(routes: &str, overlay: Option<&str>) -> Arc<CompiledModels> {
    let routes = format!("schema = 1\n{routes}");
    Arc::new(
        compile_models(
            BUILTIN_PROVIDERS,
            overlay,
            Some(&routes),
            &SecretIndex::default(),
        )
        .unwrap()
        .0,
    )
}

const ROUTES: &str = "[routes]\nchat = { provider = \"anthropic\", model = \"claude-a\" }\n";

fn lisa() -> TokenMatch {
    TokenMatch {
        id: Uuid::new_v4(),
        label: TokenLabel::Lisa,
        uid: None,
        budget: None,
    }
}

fn heartbeat(budget: Option<Budget>) -> TokenMatch {
    TokenMatch {
        id: Uuid::new_v4(),
        label: TokenLabel::Heartbeat,
        uid: None,
        budget,
    }
}

struct Ask<'a> {
    path: &'a str,
    model: &'a str,
    token: TokenMatch,
    headers: &'a [(&'a str, &'a str)],
}

fn chat(model: &str) -> Ask<'_> {
    Ask {
        path: "/anthropic/v1/messages",
        model,
        token: lisa(),
        headers: &[],
    }
}

fn admitted(models: &Arc<CompiledModels>, ask: &Ask<'_>) -> Admitted {
    let providers = models.providers();
    let target = parse_target("POST", ask.path, providers).unwrap();
    let body = json!({
        "model": ask.model,
        "max_tokens": 100,
        "messages": [{"role": "user", "content": PROMPT_CANARY}],
    })
    .to_string();
    let prepared = prepare(&target, body.into_bytes(), providers).unwrap();
    let provider = providers.get(&prepared.provider).unwrap().clone();
    let mut headers = http::HeaderMap::new();
    for (name, value) in ask.headers {
        headers.insert(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    Admitted {
        target,
        provider,
        models: Arc::clone(models),
        prepared,
        token: ask.token.clone(),
        headers,
        remote: "127.0.0.1:50000".parse().unwrap(),
        quota: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
    }
}

/// What the fake provider does with the next request.
#[derive(Clone)]
struct Script {
    status: u16,
    body: &'static str,
    outcome: Outcome,
    /// Waits for this before it answers.
    hold: Option<Arc<Notify>>,
    /// Answers with a body that sends `body` and then nothing, as a stream
    /// does; the tap finishes when the client drops it.
    stream: bool,
}

/// A streamed body after its first frame: pending until dropped.
struct Held(Option<Box<dyn Tap>>);

impl http_body::Body for Held {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, std::io::Error>>> {
        std::task::Poll::Pending
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(mut tap) = self.0.take() {
            tap.finish(Outcome::ClientAborted);
        }
    }
}

const ANSWER: &str = r#"{"content":[{"type":"text","text":"canary-answer-91be"}],"usage":{"input_tokens":10,"output_tokens":5}}"#;
const PROMPT_CANARY: &str = "canary-prompt-7f3a";

fn answer() -> Script {
    Script {
        status: 200,
        body: ANSWER,
        outcome: Outcome::Complete,
        hold: None,
        stream: false,
    }
}

/// Plays [`Script`]s through the tap the way `Upstream` would.
struct FakeUpstream {
    script: Mutex<Script>,
    calls: AtomicUsize,
}

impl FakeUpstream {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(answer()),
            calls: AtomicUsize::new(0),
        })
    }

    fn play(&self, script: Script) {
        *self.script.lock().unwrap() = script;
    }
}

impl TappedForward for FakeUpstream {
    fn forward_tapped(
        &self,
        admitted: Admitted,
        request_id: String,
        make_tap: MakeTap,
    ) -> Pin<Box<dyn Future<Output = Response<GatewayBody>> + Send + '_>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let script = self.script.lock().unwrap().clone();
        Box::pin(async move {
            let mut tap = make_tap(&TapRequest {
                provider: &admitted.provider,
                target: &admitted.target,
                model: admitted.prepared.model.as_deref(),
                stream: admitted.prepared.stream,
                token: &admitted.token,
                facts: RequestFacts::of(
                    &admitted.prepared,
                    admitted.target.kind == RouteKind::Auxiliary,
                ),
            });
            if let Some(hold) = &script.hold {
                hold.notified().await;
            }
            if script.outcome != Outcome::NotSent {
                tap.status(script.status);
                tap.observe(script.body.as_bytes());
            }
            let body = if script.stream {
                Held(Some(tap)).boxed()
            } else {
                tap.finish(script.outcome);
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed()
            };
            let mut response = Response::new(body);
            response
                .headers_mut()
                .insert("x-andromeda-request-id", request_id.parse().unwrap());
            response
        })
    }
}

/// Keeps records in memory; totals are seeded use plus the records.
#[derive(Default)]
struct FakeLedger {
    records: Mutex<Vec<ModelUsageRecord>>,
    seeded: Mutex<HashMap<LedgerKey, Usage>>,
    fail: AtomicBool,
    /// Answers one total fewer than asked.
    short: AtomicBool,
    /// When set, a record waits for it before it counts.
    gate: Mutex<Option<Arc<Notify>>>,
}

impl FakeLedger {
    fn seed(&self, key: LedgerKey, usage: Usage) {
        self.seeded.lock().unwrap().insert(key, usage);
    }

    fn records(&self) -> Vec<ModelUsageRecord> {
        self.records.lock().unwrap().clone()
    }
}

fn keys_of(record: &ModelUsageRecord) -> Vec<LedgerKey> {
    let day = record.at.date_naive();
    let mut keys = vec![
        LedgerKey::Day(day),
        LedgerKey::Month {
            year: chrono::Datelike::year(&day),
            month: chrono::Datelike::month(&day),
        },
    ];
    // A session's requests are not the unattributed day's (#216 review).
    if !matches!(record.attribution, Attribution::Session { .. }) {
        keys.push(LedgerKey::UnattributedDay(day));
    }
    if let Some(origin) = &record.origin {
        keys.push(LedgerKey::OriginDay(origin.clone(), day));
    }
    keys
}

impl UsageLedger for FakeLedger {
    fn record_model(&self, record: ModelUsageRecord) -> LedgerFuture<'_> {
        Box::pin(async move {
            let gate = self.gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                gate.notified().await;
            }
            if self.fail.load(Ordering::SeqCst) {
                return Err(LedgerError("disk full".to_owned()));
            }
            self.records.lock().unwrap().push(record);
            Ok(())
        })
    }

    /// Rows by provider only: no sessions.
    fn records_sessions(&self) -> bool {
        false
    }

    fn query(&self, query: &UsageQuery) -> Result<Vec<UsageRow>, LedgerError> {
        let mut rows: std::collections::BTreeMap<String, UsageRow> =
            std::collections::BTreeMap::new();
        for record in self.records.lock().unwrap().iter() {
            if record.at < query.since || record.at >= query.until {
                continue;
            }
            let row = rows.entry(record.provider.to_string()).or_default();
            row.key
                .insert("provider".to_owned(), record.provider.to_string());
            row.requests += record.usage.requests;
            row.tokens_in += record.usage.tokens_in;
            row.tokens_out += record.usage.tokens_out;
        }
        Ok(rows.into_values().collect())
    }

    fn totals(&self, keys: &[LedgerKey]) -> Vec<Usage> {
        let seeded = self.seeded.lock().unwrap();
        let records = self.records.lock().unwrap();
        let keys = if self.short.load(Ordering::SeqCst) {
            &keys[1..]
        } else {
            keys
        };
        keys.iter()
            .map(|key| {
                let mut total = seeded.get(key).cloned().unwrap_or_default();
                for record in records
                    .iter()
                    .filter(|record| keys_of(record).contains(key))
                {
                    total = total.saturating_add(&record.usage);
                }
                total
            })
            .collect()
    }
}

/// The audit log: keeps its entries, or fails, or hangs.
#[derive(Default)]
struct Kept {
    entries: Mutex<Vec<AuditEntry>>,
    fail: AtomicBool,
    hang: AtomicBool,
}

impl Kept {
    fn of(&self, kind: &str) -> Vec<AuditEntry> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .filter(|entry| entry.kind == kind)
            .cloned()
            .collect()
    }
}

impl GatewayAudit for Kept {
    fn record(&self, entry: AuditEntry) -> AuditFuture<'_> {
        Box::pin(async move {
            if self.hang.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.fail.load(Ordering::SeqCst) {
                return Err(AuditError("audit volume full".to_owned()));
            }
            self.entries.lock().unwrap().push(entry);
            Ok(())
        })
    }
}

struct Rig {
    metering: Arc<Metering>,
    upstream: Arc<FakeUpstream>,
    ledger: Arc<FakeLedger>,
    audit: Arc<Kept>,
    /// The clock; starts at [`new_years_eve`].
    now: Arc<Mutex<DateTime<Utc>>>,
}

fn rig(budgets: Budgets, config: &GatewayConfig) -> Rig {
    rig_timed(budgets, config, crate::audit::WRITE_TIMEOUT)
}

/// The rig with `limit` for audit and ledger writes.
fn rig_timed(budgets: Budgets, config: &GatewayConfig, limit: Duration) -> Rig {
    rig_full(budgets, config, limit, None)
}

/// The rig, with mode A's sessions if given.
fn rig_full(
    budgets: Budgets,
    config: &GatewayConfig,
    limit: Duration,
    sessions: Option<Arc<dyn SessionLookup>>,
) -> Rig {
    let upstream = FakeUpstream::new();
    let ledger = Arc::new(FakeLedger::default());
    let now = Arc::new(Mutex::new(new_years_eve()));
    let audit = Arc::new(Kept::default());
    let metering = Metering::new(
        Arc::clone(&upstream) as Arc<dyn TappedForward>,
        Arc::clone(&ledger) as Arc<dyn UsageLedger>,
        AuditPipe::with_write_timeout(Arc::clone(&audit) as Arc<dyn GatewayAudit>, limit),
        budgets,
        config,
    )
    .with_write_timeout(limit);
    let metering = match sessions {
        Some(sessions) => metering.with_sessions(sessions),
        None => metering,
    }
    .with_clock({
        let now = Arc::clone(&now);
        Arc::new(move || *now.lock().unwrap())
    });
    Rig {
        metering: Arc::new(metering),
        upstream,
        ledger,
        now,
        audit,
    }
}

struct Answer {
    status: u16,
    id: String,
    retry_after: Option<String>,
    body: Value,
}

async fn ask(metering: &Metering, admitted: Admitted) -> Answer {
    let response = metering.forward(admitted).await;
    let status = response.status().as_u16();
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned())
    };
    let id = header("x-andromeda-request-id").unwrap();
    let retry_after = header("retry-after");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        // The gateway's own part: a provider-shaped refusal carries the
        // 00 shape as `andromeda` (T05 §4.9).
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        match value.get("andromeda").cloned() {
            // The message lives once, in the family's `error.message`.
            Some(mut ours) => {
                if let Some(message) = value["error"]["message"].as_str() {
                    let message = message.split_once("] ").map_or(message, |(_, rest)| rest);
                    ours["message"] = Value::String(message.to_owned());
                }
                ours
            }
            None => value,
        }
    };
    // The ledger's task runs on this runtime.
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    Answer {
        status,
        id,
        retry_after,
        body,
    }
}

fn requests(limit: u64) -> Budget {
    Budget {
        requests: Some(limit),
        ..Budget::default()
    }
}

#[tokio::test]
async fn requests_are_recorded_with_their_usage_and_attribution() {
    let rig = rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    let answer = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(answer.status, 200);
    let records = rig.ledger.records();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.request_id.to_string(), answer.id);
    assert_eq!(record.provider.as_str(), "anthropic");
    assert_eq!(record.model.as_deref(), Some("claude-a"));
    assert_eq!(
        record.attribution,
        Attribution::Unattributed {
            label: TokenLabel::Lisa
        }
    );
    assert_eq!(record.origin, None);
    assert_eq!(record.at, new_years_eve());
    assert_eq!(
        (
            record.usage.requests,
            record.usage.tokens_in,
            record.usage.tokens_out
        ),
        (1, 10, 5)
    );
    assert_eq!(
        (record.source, record.outcome),
        (Source::Body, Outcome::Complete)
    );
}

/// T05 §4.8.3: each scope that applies refuses once its budget is used up,
/// saying which, by how much, and when it resets.
#[tokio::test]
async fn a_used_up_budget_is_refused_with_its_scope() {
    let day = new_years_eve().date_naive();
    let used = Usage {
        requests: 3,
        tokens_out: 900,
        ..Usage::default()
    };
    let cases = [
        (
            Budgets {
                daily: requests(3),
                ..Budgets::default()
            },
            LedgerKey::Day(day),
            "day",
            "2026-12-31",
            "requests",
            "2027-01-01T00:00:00Z",
        ),
        (
            Budgets {
                monthly: Budget {
                    tokens_out: Some(900),
                    ..Budget::default()
                },
                ..Budgets::default()
            },
            LedgerKey::Month {
                year: 2026,
                month: 12,
            },
            "month",
            "2026-12",
            "tokens_out",
            "2027-01-01T00:00:00Z",
        ),
        (
            Budgets {
                unattributed_daily: requests(3),
                ..Budgets::default()
            },
            LedgerKey::UnattributedDay(day),
            "unattributed_day",
            "2026-12-31",
            "requests",
            "2027-01-01T00:00:00Z",
        ),
    ];
    let models = models(ROUTES, None);
    for (budgets, key, scope, key_text, dimension, resets_at) in cases {
        let rig = rig(budgets, &GatewayConfig::default());
        rig.ledger.seed(key, used.clone());
        let answer = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
        assert_eq!(answer.status, 429, "{scope}");
        assert_eq!(answer.body["error"], "budget_exhausted");
        let details = &answer.body["details"];
        assert_eq!(details["scope"], scope);
        assert_eq!(details["key"], key_text);
        assert_eq!(details["dimension"], dimension);
        assert_eq!(details["resets_at"], resets_at);
        assert_eq!(answer.retry_after.as_deref(), Some("30"), "{scope}");
        if scope == "day" {
            // F05 §3.5's wording.
            assert_eq!(
                answer.body["message"],
                "daily requests budget exhausted (3 / 3); resets at 2027-01-01T00:00:00Z.\n\
                 Operator: \"andromeda usage\" shows details; raising the budget needs confirmation in the console."
            );
        }
        assert_eq!(rig.upstream.calls.load(Ordering::SeqCst), 0);
    }
    // Heartbeat requests also count in their origin's day.
    let rig = rig(
        Budgets {
            origin_daily: [("heartbeat".to_owned(), requests(3))].into(),
            ..Budgets::default()
        },
        &GatewayConfig::default(),
    );
    rig.ledger
        .seed(LedgerKey::OriginDay("heartbeat".to_owned(), day), used);
    let lisa_answer = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(
        lisa_answer.status, 200,
        "LISA's own requests are not heartbeat's"
    );
    let mut beat = chat("claude-a");
    beat.token = heartbeat(None);
    let answer = ask(&rig.metering, admitted(&models, &beat)).await;
    assert_eq!(answer.status, 429);
    assert_eq!(answer.body["details"]["scope"], "origin_day");
    assert_eq!(answer.body["details"]["origin"], "heartbeat");
    assert_eq!(answer.body["details"]["limit"], 3);
    assert_eq!(answer.body["details"]["used"], 3);
}

/// A heartbeat run's own budget lives with its token: counted in memory,
/// no reset, forgotten with the token.
#[tokio::test]
async fn a_token_budget_counts_its_own_requests() {
    let rig = rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    let token = heartbeat(Some(requests(1)));
    let mut beat = chat("claude-a");
    beat.token = token.clone();
    let first = ask(&rig.metering, admitted(&models, &beat)).await;
    assert_eq!(first.status, 200);
    assert_eq!(rig.ledger.records()[0].origin.as_deref(), Some("heartbeat"));
    let second = ask(&rig.metering, admitted(&models, &beat)).await;
    assert_eq!(second.status, 429);
    assert_eq!(second.body["details"]["scope"], "token");
    assert_eq!(second.body["details"]["key"], token.id.to_string());
    assert_eq!(second.body["details"].get("resets_at"), None);
    assert_eq!(second.retry_after, None);
    // Another token is not affected.
    let mut other = chat("claude-a");
    other.token = heartbeat(Some(requests(1)));
    assert_eq!(
        ask(&rig.metering, admitted(&models, &other)).await.status,
        200
    );
    rig.metering.forget_token(token.id);
    assert_eq!(
        ask(&rig.metering, admitted(&models, &beat)).await.status,
        200
    );
}

/// Adversarial (T05 §4.8.3): concurrent requests cannot exceed a request
/// budget, and a finished request counts until the ledger has it, so no
/// window lets one more through.
#[tokio::test]
async fn requests_in_flight_count_until_the_ledger_has_them() {
    let rig = Arc::new(rig(
        Budgets {
            daily: requests(2),
            ..Budgets::default()
        },
        &GatewayConfig::default(),
    ));
    let models = models(ROUTES, None);
    let hold = Arc::new(Notify::new());
    rig.upstream.play(Script {
        hold: Some(Arc::clone(&hold)),
        ..answer()
    });
    let mut waiting = Vec::new();
    for _ in 0..2 {
        let rig = Arc::clone(&rig);
        let admitted = admitted(&models, &chat("claude-a"));
        waiting.push(tokio::spawn(async move {
            ask(&rig.metering, admitted).await.status
        }));
    }
    while rig.upstream.calls.load(Ordering::SeqCst) < 2 {
        tokio::task::yield_now().await;
    }
    rig.upstream.play(answer());
    let third = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(third.status, 429, "two in flight use up a budget of two");
    assert_eq!(third.body["details"]["used"], 2);
    // The two finish, but the ledger is slow: they still count.
    let gate = Arc::new(Notify::new());
    *rig.ledger.gate.lock().unwrap() = Some(Arc::clone(&gate));
    hold.notify_waiters();
    for task in waiting {
        assert_eq!(task.await.unwrap(), 200);
    }
    assert_eq!(rig.ledger.records().len(), 0);
    let fourth = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(fourth.status, 429, "settled but not yet in the ledger");
    gate.notify_waiters();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(rig.ledger.records().len(), 2);
    let fifth = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(fifth.status, 429, "now counted by the ledger");
    assert_eq!(fifth.body["details"]["used"], 2);
}

/// What was never sent is never charged, and gives its place back.
#[tokio::test]
async fn an_unsent_request_charges_nothing() {
    let rig = rig(
        Budgets {
            daily: requests(1),
            ..Budgets::default()
        },
        &GatewayConfig::default(),
    );
    let models = models(ROUTES, None);
    rig.upstream.play(Script {
        outcome: Outcome::NotSent,
        ..answer()
    });
    ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(rig.ledger.records().len(), 0);
    rig.upstream.play(answer());
    let next = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(next.status, 200);
    assert_eq!(rig.ledger.records().len(), 1);
}

#[tokio::test]
async fn an_error_status_charges_the_request_only() {
    let rig = rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    rig.upstream.play(Script {
        status: 429,
        body: r#"{"error":{}}"#,
        ..answer()
    });
    ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    let record = rig.ledger.records().pop().unwrap();
    assert_eq!(
        (
            record.usage.requests,
            record.usage.tokens_in,
            record.usage.tokens_out,
            record.source
        ),
        (1, 0, 0, Source::ErrorStatus)
    );
}

/// T05 §4.6.4: auxiliary requests go through G11 but no budget counts
/// them, so a used-up budget does not stop them and they charge nothing.
#[tokio::test]
async fn auxiliary_requests_are_not_budgeted() {
    let rig = rig(
        Budgets {
            daily: requests(0),
            ..Budgets::default()
        },
        &GatewayConfig::default(),
    );
    let models = models(ROUTES, None);
    let count = Ask {
        path: "/anthropic/v1/messages/count_tokens",
        ..chat("claude-a")
    };
    assert_eq!(
        ask(&rig.metering, admitted(&models, &count)).await.status,
        200
    );
    assert_eq!(rig.ledger.records().len(), 0);
    let off_route = Ask {
        path: "/anthropic/v1/messages/count_tokens",
        ..chat("claude-other")
    };
    assert_eq!(
        ask(&rig.metering, admitted(&models, &off_route))
            .await
            .status,
        403
    );
}

/// T05 §4.8.3: under a cost budget, a model without a price would spend
/// it uncounted, so it is refused unless the registry allows that.
#[tokio::test]
async fn unpriced_models_are_refused_under_a_cost_budget() {
    let budgets = Budgets {
        monthly: Budget {
            cost_usd_micros: Some(1_000_000),
            ..Budget::default()
        },
        ..Budgets::default()
    };
    let rig = rig(budgets, &GatewayConfig::default());
    let unpriced = models(ROUTES, None);
    let answer = ask(&rig.metering, admitted(&unpriced, &chat("claude-a"))).await;
    assert_eq!(answer.status, 429);
    assert_eq!(answer.body["details"]["reason"], "unpriced_model");
    assert_eq!(answer.body["details"]["scope"], "month");
    let price = "[[price]]\nprovider = \"anthropic\"\nmodels = [\"claude-*\"]\n\
                 input_usd_micros_per_mtok = 3000000\noutput_usd_micros_per_mtok = 15000000\n";
    let priced = models(
        ROUTES,
        Some(&format!("schema = 1\n[pricing]\nenabled = true\n{price}")),
    );
    assert_eq!(
        ask(&rig.metering, admitted(&priced, &chat("claude-a")))
            .await
            .status,
        200
    );
    // 10 × 3 + 5 × 15 = 105 µ$.
    assert_eq!(rig.ledger.records()[0].usage.cost_usd_micros, 105);
    // A price table that is switched off prices nothing.
    let disabled = models(ROUTES, Some(&format!("schema = 1\n{price}")));
    assert_eq!(
        ask(&rig.metering, admitted(&disabled, &chat("claude-a")))
            .await
            .status,
        429
    );
    let allowed = models(
        ROUTES,
        Some("schema = 1\n[pricing]\nunpriced = \"allow\"\n"),
    );
    assert_eq!(
        ask(&rig.metering, admitted(&allowed, &chat("claude-a")))
            .await
            .status,
        200
    );
    // The ledger is told which requests had no price (§4.11.4's
    // `unpriced_requests`): the priced one is not, the allowed one is, and
    // its cost 0 is no cost known.
    let records = rig.ledger.records();
    assert_eq!(records.len(), 2, "{records:?}");
    assert!(!records[0].unpriced, "priced");
    assert!(records[1].unpriced, "unpriced = \"allow\"");
    assert_eq!(records[1].usage.cost_usd_micros, 0);
}

/// G11 without a session: the routes' whitelist (routes ∪ fallback ∪
/// allow) and the provider's own.
#[tokio::test]
async fn models_outside_the_routes_are_refused() {
    let rig = rig(Budgets::default(), &GatewayConfig::default());
    let none = models("", None);
    let answer = ask(&rig.metering, admitted(&none, &chat("claude-a"))).await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.body["details"]["reason"], "no_routes");
    let routed = models(ROUTES, None);
    let answer = ask(&rig.metering, admitted(&routed, &chat("claude-b"))).await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.body["details"]["reason"], "model_not_routed");
    let allowed = models(
        &format!("{ROUTES}[[allow]]\nprovider = \"anthropic\"\nmodels = [\"claude-b*\"]\n"),
        None,
    );
    assert_eq!(
        ask(&rig.metering, admitted(&allowed, &chat("claude-b-1")))
            .await
            .status,
        200
    );
    let fallback = models(
        &format!(
            "{ROUTES}[fallback]\nstrong = [{{ provider = \"anthropic\", model = \"claude-c\" }}]\n"
        ),
        None,
    );
    assert_eq!(
        ask(&rig.metering, admitted(&fallback, &chat("claude-c")))
            .await
            .status,
        200
    );
    assert_eq!(rig.upstream.calls.load(Ordering::SeqCst), 2);
}

/// Adversarial (T05 §4.7): a session header is refused, never treated as
/// "no session", until T05-16 can check it.
#[tokio::test]
async fn a_session_header_is_refused_not_ignored() {
    let rig = rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    let ask_with = Ask {
        headers: &[("x-andromeda-session", "ses_00000000000000000000000000")],
        ..chat("claude-a")
    };
    let answer = ask(&rig.metering, admitted(&models, &ask_with)).await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.body["details"]["reason"], "session_invalid");
    assert_eq!(rig.upstream.calls.load(Ordering::SeqCst), 0);
}

/// G13: past the upstream concurrency a request waits for the queue time,
/// then is told the gateway is busy; a finished request frees its permit.
#[tokio::test]
async fn upstream_permits_queue_then_refuse() {
    let config = GatewayConfig {
        max_upstream_concurrency: 1,
        queue_timeout_seconds: 1,
        ..GatewayConfig::default()
    };
    let rig = Arc::new(rig(Budgets::default(), &config));
    let models = models(ROUTES, None);
    let hold = Arc::new(Notify::new());
    rig.upstream.play(Script {
        hold: Some(Arc::clone(&hold)),
        ..answer()
    });
    let first = {
        let rig = Arc::clone(&rig);
        let admitted = admitted(&models, &chat("claude-a"));
        tokio::spawn(async move { ask(&rig.metering, admitted).await.status })
    };
    while rig.upstream.calls.load(Ordering::SeqCst) < 1 {
        tokio::task::yield_now().await;
    }
    rig.upstream.play(answer());
    let busy = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(busy.status, 503);
    assert_eq!(busy.body["error"], "gateway_busy");
    hold.notify_waiters();
    assert_eq!(first.await.unwrap(), 200);
    assert_eq!(
        ask(&rig.metering, admitted(&models, &chat("claude-a")))
            .await
            .status,
        200
    );
}

/// T05 §4.8.4: a ledger that fails closes the gateway; it does not go on
/// serving unrecorded requests.
#[tokio::test]
async fn a_failed_ledger_closes_the_gateway() {
    let rig = rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    rig.ledger.fail.store(true, Ordering::SeqCst);
    assert_eq!(
        ask(&rig.metering, admitted(&models, &chat("claude-a")))
            .await
            .status,
        200
    );
    assert!(rig.metering.ledger_failed());
    assert_eq!(rig.metering.ledger_failure().as_deref(), Some("disk full"));
    let answer = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(answer.status, 503, "as every audited operation, T04 §4.12");
    assert_eq!(answer.body["error"], "storage_unavailable", "00 §4.4");
    assert_eq!(answer.body["details"]["reason"], "ledger_unavailable");
    assert_eq!(rig.upstream.calls.load(Ordering::SeqCst), 1);
}

/// Starts `ask` in a task that the fake upstream holds until `hold` is
/// notified; returns once the request has reached the upstream.
async fn held(
    rig: &Arc<Rig>,
    models: &Arc<CompiledModels>,
    request: &Ask<'_>,
    hold: &Arc<Notify>,
) -> tokio::task::JoinHandle<u16> {
    let before = rig.upstream.calls.load(Ordering::SeqCst);
    rig.upstream.play(Script {
        hold: Some(Arc::clone(hold)),
        ..answer()
    });
    let task = {
        let rig = Arc::clone(rig);
        let admitted = admitted(models, request);
        tokio::spawn(async move { ask(&rig.metering, admitted).await.status })
    };
    while rig.upstream.calls.load(Ordering::SeqCst) == before {
        tokio::task::yield_now().await;
    }
    rig.upstream.play(answer());
    task
}

/// Adversarial (#201 review): a request in flight counts in every window
/// a check looks at while it is in flight, across midnight and into a new
/// month, and then in the window it completed in. `requests` stays exact.
#[tokio::test]
async fn in_flight_requests_count_across_midnight_and_the_month() {
    let models = models(ROUTES, None);
    for (budgets, key) in [
        (
            Budgets {
                daily: requests(1),
                ..Budgets::default()
            },
            "2027-01-01",
        ),
        (
            Budgets {
                monthly: requests(1),
                ..Budgets::default()
            },
            "2027-01",
        ),
        (
            Budgets {
                unattributed_daily: requests(1),
                ..Budgets::default()
            },
            "2027-01-01",
        ),
    ] {
        let rig = Arc::new(rig(budgets, &GatewayConfig::default()));
        let hold = Arc::new(Notify::new());
        let first = held(&rig, &models, &chat("claude-a"), &hold).await;
        *rig.now.lock().unwrap() = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 10).unwrap();
        let during = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
        assert_eq!(
            during.status, 429,
            "{key}: admitted yesterday, still in flight"
        );
        assert_eq!(during.body["details"]["key"], key);
        assert_eq!(during.body["details"]["used"], 1);
        hold.notify_one();
        assert_eq!(first.await.unwrap(), 200);
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let records = rig.ledger.records();
        assert_eq!(
            records[0].at,
            Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 10).unwrap()
        );
        // The ledger itself now counts it in the new window, so the next
        // refusal does not rest on the in-flight count (#201 re-review).
        let new_year = Utc
            .with_ymd_and_hms(2027, 1, 1, 0, 0, 10)
            .unwrap()
            .date_naive();
        let totals = rig.ledger.totals(&[
            LedgerKey::Day(new_year),
            LedgerKey::Month {
                year: 2027,
                month: 1,
            },
            LedgerKey::UnattributedDay(new_year),
        ]);
        assert!(totals.iter().all(|usage| usage.requests == 1), "{totals:?}");
        let after = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
        assert_eq!(after.status, 429, "{key}: now in the ledger's new window");
    }
}

/// Adversarial (#201 review): a ledger that answers fewer totals than
/// asked never lets a budget count as unused.
#[tokio::test]
async fn a_ledger_that_answers_short_fails_closed() {
    let rig = rig(
        Budgets {
            daily: requests(10),
            monthly: requests(10),
            ..Budgets::default()
        },
        &GatewayConfig::default(),
    );
    rig.ledger.short.store(true, Ordering::SeqCst);
    let models = models(ROUTES, None);
    let answer = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(answer.status, 500);
    assert_eq!(answer.body["details"]["reason"], "ledger_totals");
    assert_eq!(rig.upstream.calls.load(Ordering::SeqCst), 0);
}

/// Adversarial (#201 review): a client that leaves while queued at G13
/// gives back its in-flight count and takes no permit with it.
#[tokio::test]
async fn a_client_that_leaves_while_queued_gives_its_place_back() {
    let config = GatewayConfig {
        max_upstream_concurrency: 1,
        queue_timeout_seconds: 30,
        ..GatewayConfig::default()
    };
    let rig = Arc::new(rig(
        Budgets {
            daily: requests(2),
            ..Budgets::default()
        },
        &config,
    ));
    let models = models(ROUTES, None);
    let hold = Arc::new(Notify::new());
    let first = held(&rig, &models, &chat("claude-a"), &hold).await;
    let queued = {
        let rig = Arc::clone(&rig);
        let admitted = admitted(&models, &chat("claude-a"));
        tokio::spawn(async move { ask(&rig.metering, admitted).await.status })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!queued.is_finished(), "waiting for the permit");
    queued.abort();
    assert!(queued.await.unwrap_err().is_cancelled());
    // With its count gone, a third request passes G12 (one of two in
    // flight) and queues for the permit instead of being refused.
    let third = {
        let rig = Arc::clone(&rig);
        let admitted = admitted(&models, &chat("claude-a"));
        tokio::spawn(async move { ask(&rig.metering, admitted).await.status })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!third.is_finished(), "admitted and queued, not refused");
    hold.notify_one();
    assert_eq!(first.await.unwrap(), 200);
    assert_eq!(third.await.unwrap(), 200, "the permit was free for it");
    assert_eq!(rig.upstream.calls.load(Ordering::SeqCst), 2);
}

/// Adversarial (#201 review): a client that drops a stream midway gives
/// both permits back and is charged as aborted, its output estimated.
#[tokio::test]
async fn a_stream_dropped_midway_gives_its_permits_back_and_is_charged() {
    let config = GatewayConfig {
        max_upstream_concurrency: 1,
        queue_timeout_seconds: 1,
        ..GatewayConfig::default()
    };
    let rig = rig(Budgets::default(), &config);
    let models = models(ROUTES, None);
    rig.upstream.play(Script {
        stream: true,
        body: "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":120,\"output_tokens\":1}}}\n\n",
        ..answer()
    });
    let response = rig
        .metering
        .forward(admitted(&models, &chat("claude-a")))
        .await;
    assert_eq!(response.status(), 200);
    rig.upstream.play(answer());
    let busy = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(busy.status, 503, "an open stream holds its permits");
    drop(response);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let record = rig.ledger.records().pop().expect("the aborted stream");
    assert_eq!(
        (record.outcome, record.source),
        (Outcome::ClientAborted, Source::Estimated)
    );
    // The reported input, and the request's own limit as output.
    assert_eq!((record.tokens.input, record.tokens.output), (120, 100));
    assert_eq!(
        ask(&rig.metering, admitted(&models, &chat("claude-a")))
            .await
            .status,
        200
    );
}

/// Adversarial (#201 review, T05 §4.8.4 现状): a request waiting for its
/// provider's permit holds no global one, so other providers go on.
#[tokio::test]
async fn a_provider_at_its_limit_holds_no_global_permit_while_it_waits() {
    let config = GatewayConfig {
        max_upstream_concurrency: 2,
        queue_timeout_seconds: 2,
        ..GatewayConfig::default()
    };
    let rig = Arc::new(rig(Budgets::default(), &config));
    let models = models(
        &format!("{ROUTES}[[allow]]\nprovider = \"gemini\"\nmodels = [\"gemini-*\"]\n"),
        Some("schema = 1\n[[provider]]\nid = \"anthropic\"\nlimits = { max_concurrency = 1 }\n"),
    );
    let hold = Arc::new(Notify::new());
    let first = held(&rig, &models, &chat("claude-a"), &hold).await;
    let second = {
        let rig = Arc::clone(&rig);
        let admitted = admitted(&models, &chat("claude-a"));
        tokio::spawn(async move { ask(&rig.metering, admitted).await.status })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        rig.upstream.calls.load(Ordering::SeqCst),
        1,
        "the second waits for anthropic's permit"
    );
    let gemini = Ask {
        path: "/gemini/v1beta/models/gemini-a:generateContent",
        ..chat("gemini-a")
    };
    let started = tokio::time::Instant::now();
    let answer = ask(&rig.metering, admitted(&models, &gemini)).await;
    assert_eq!(answer.status, 200, "the free global permit is still free");
    assert!(started.elapsed() < Duration::from_secs(1));
    hold.notify_one();
    assert_eq!(first.await.unwrap(), 200);
    assert_eq!(second.await.unwrap(), 200);
}

/// T05 §4.10: every request that reaches `Metering` is audited once, as
/// answered or as refused, without any request or response content.
#[tokio::test]
async fn every_request_is_audited_once_without_content() {
    let rig = rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    let served = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    let refused = ask(&rig.metering, admitted(&models, &chat("claude-b"))).await;
    rig.upstream.play(Script {
        outcome: Outcome::NotSent,
        ..answer()
    });
    ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let records = rig.audit.of("model.request");
    assert_eq!(records.len(), 3);
    let ok = records
        .iter()
        .find(|entry| entry.data["request_id"] == served.id.as_str())
        .unwrap();
    assert_eq!(ok.principal, andromeda_core::Principal::Harness);
    assert_eq!(ok.summary, "anthropic claude-a 200 in=10 out=5");
    let data = &ok.data;
    assert_eq!(data["outcome"], "ok");
    assert_eq!(data["status"], 200);
    assert_eq!(data["path"], "/v1/messages");
    assert_eq!(data["token_label"], "lisa");
    assert_eq!(data["attribution"], "unattributed");
    assert_eq!(data["usage"]["source"], "body");
    assert_eq!(data["usage"]["input"], 10);
    assert_eq!(data["cost_usd_micros"], Value::Null, "no price row");
    assert_eq!(data["response_bytes"], ANSWER.len());
    assert!(data["latency_ms"]["total"].is_u64());
    let no = records
        .iter()
        .find(|entry| entry.data["request_id"] == refused.id.as_str())
        .unwrap();
    assert_eq!(
        (
            &no.data["outcome"],
            &no.data["status"],
            &no.data["error"],
            &no.data["reason"]
        ),
        (
            &json!("refused"),
            &json!(403),
            &json!("forbidden"),
            &json!("model_not_routed")
        )
    );
    assert!(
        records
            .iter()
            .any(|entry| entry.data["outcome"] == "not_sent" && entry.data["usage"].is_null())
    );
    // Adversarial: neither the prompt nor the answer is in any record.
    let all = format!("{:?}", rig.audit.entries.lock().unwrap());
    assert!(!all.contains(PROMPT_CANARY));
    assert!(!all.contains("canary-answer-91be"));
}

/// T05 §4.10: `budget.exceeded` once per scope, key and dimension; every
/// refusal still has its `model.request`; a new window writes it again.
#[tokio::test]
async fn budget_exceeded_is_audited_once_per_window() {
    let rig = rig(
        Budgets {
            daily: requests(1),
            ..Budgets::default()
        },
        &GatewayConfig::default(),
    );
    let models = models(ROUTES, None);
    let today = new_years_eve().date_naive();
    rig.ledger.seed(
        LedgerKey::Day(today),
        Usage {
            requests: 1,
            ..Usage::default()
        },
    );
    for _ in 0..3 {
        assert_eq!(
            ask(&rig.metering, admitted(&models, &chat("claude-a")))
                .await
                .status,
            429
        );
    }
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(rig.audit.of("model.request").len(), 3);
    let exceeded = rig.audit.of("budget.exceeded");
    assert_eq!(exceeded.len(), 1);
    let data = &exceeded[0].data;
    assert_eq!(data["scope"], "day");
    assert_eq!(data["key"], "2026-12-31");
    assert_eq!(data["dimension"], "requests");
    assert_eq!(data["limit"], 1);
    assert_eq!(data["used"], 1);
    assert_eq!(data["provider"], "anthropic");
    assert_eq!(data["model"], "claude-a");
    assert_eq!(data["session"], Value::Null);
    // The next day is a new window.
    let tomorrow = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 10).unwrap();
    *rig.now.lock().unwrap() = tomorrow;
    rig.ledger.seed(
        LedgerKey::Day(tomorrow.date_naive()),
        Usage {
            requests: 1,
            ..Usage::default()
        },
    );
    ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(rig.audit.of("budget.exceeded").len(), 2);
}

/// T05 §4.12: an audit log that fails closes the gateway rather than let
/// it serve unaudited requests.
#[tokio::test]
async fn a_failed_audit_closes_the_gateway() {
    let rig = rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    rig.audit.fail.store(true, Ordering::SeqCst);
    assert_eq!(
        ask(&rig.metering, admitted(&models, &chat("claude-a")))
            .await
            .status,
        200
    );
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let answer = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(answer.status, 503, "as every audited operation, T04 §4.12");
    assert_eq!(answer.body["error"], "storage_unavailable", "00 §4.4");
    assert_eq!(answer.body["details"]["reason"], "audit_unavailable");
    assert_eq!(rig.upstream.calls.load(Ordering::SeqCst), 1);
}

/// #203 review (blocking): a client that leaves while queued at G13 still
/// has its `model.request`, as `client_aborted` with nothing sent.
#[tokio::test]
async fn a_client_that_leaves_while_queued_is_audited() {
    let config = GatewayConfig {
        max_upstream_concurrency: 1,
        queue_timeout_seconds: 30,
        ..GatewayConfig::default()
    };
    let rig = Arc::new(rig(Budgets::default(), &config));
    let models = models(ROUTES, None);
    let hold = Arc::new(Notify::new());
    let first = held(&rig, &models, &chat("claude-a"), &hold).await;
    let queued = {
        let rig = Arc::clone(&rig);
        let admitted = admitted(&models, &chat("claude-a"));
        tokio::spawn(async move { ask(&rig.metering, admitted).await.status })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    queued.abort();
    assert!(queued.await.unwrap_err().is_cancelled());
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let records = rig.audit.of("model.request");
    assert_eq!(records.len(), 1, "the queued one, before the held one ends");
    let data = &records[0].data;
    assert_eq!(data["outcome"], "client_aborted");
    assert_eq!(data["usage"], Value::Null);
    assert_eq!(data["model"], "claude-a");
    hold.notify_one();
    assert_eq!(first.await.unwrap(), 200);
}

/// #203 review: an unpriced model is not a used-up budget, so it neither
/// writes `budget.exceeded` nor takes the place of a real one that day.
#[tokio::test]
async fn an_unpriced_refusal_is_not_budget_exceeded() {
    let rig = rig(
        Budgets {
            daily: Budget {
                cost_usd_micros: Some(10),
                ..Budget::default()
            },
            ..Budgets::default()
        },
        &GatewayConfig::default(),
    );
    let unpriced = models(ROUTES, None);
    let answer = ask(&rig.metering, admitted(&unpriced, &chat("claude-a"))).await;
    assert_eq!(answer.body["details"]["reason"], "unpriced_model");
    rig.ledger.seed(
        LedgerKey::Day(new_years_eve().date_naive()),
        Usage {
            cost_usd_micros: 10,
            ..Usage::default()
        },
    );
    let priced = models(
        ROUTES,
        Some(
            "schema = 1\n[pricing]\nenabled = true\n[[price]]\nprovider = \"anthropic\"\n\
             models = [\"claude-*\"]\ninput_usd_micros_per_mtok = 1\noutput_usd_micros_per_mtok = 1\n",
        ),
    );
    let answer = ask(&rig.metering, admitted(&priced, &chat("claude-a"))).await;
    assert_eq!(answer.status, 429);
    assert_eq!(answer.body["details"]["dimension"], "cost_usd_micros");
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let exceeded = rig.audit.of("budget.exceeded");
    assert_eq!(exceeded.len(), 1, "only the real one");
    assert_eq!(exceeded[0].data["limit"], 10);
}

/// #203 review: a client-chosen model name is cut in the audit, so a
/// record stays small and carries no smuggled text.
#[tokio::test]
async fn client_text_is_clipped_in_the_audit() {
    let rig = rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    let long = format!("claude-{}", "x".repeat(5000));
    ask(&rig.metering, admitted(&models, &chat(&long))).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let record = rig.audit.of("model.request").pop().unwrap();
    let model = record.data["model"].as_str().unwrap();
    assert!(
        model.len() <= crate::audit::TEXT_BYTES + 3,
        "{}",
        model.len()
    );
    assert!(model.ends_with('…'));
    assert!(record.summary.len() < 400);
    assert_eq!(record.data["tokens_in"], Value::Null);
}

/// #203 review: an audit log or a ledger that hangs closes the gateway
/// like one that fails, rather than let records pile up.
#[tokio::test]
async fn a_hanging_audit_or_ledger_closes_the_gateway() {
    let models = models(ROUTES, None);
    let rig = rig_timed(
        Budgets::default(),
        &GatewayConfig::default(),
        Duration::from_millis(50),
    );
    rig.audit.hang.store(true, Ordering::SeqCst);
    assert_eq!(
        ask(&rig.metering, admitted(&models, &chat("claude-a")))
            .await
            .status,
        200
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    let answer = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(
        (
            answer.status,
            &answer.body["error"],
            &answer.body["details"]["reason"]
        ),
        (
            503,
            &json!("storage_unavailable"),
            &json!("audit_unavailable")
        )
    );
    let rig = rig_timed(
        Budgets::default(),
        &GatewayConfig::default(),
        Duration::from_millis(50),
    );
    *rig.ledger.gate.lock().unwrap() = Some(Arc::new(Notify::new()));
    assert_eq!(
        ask(&rig.metering, admitted(&models, &chat("claude-a")))
            .await
            .status,
        200
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(rig.metering.ledger_failed());
    assert!(
        rig.metering
            .ledger_failure()
            .unwrap()
            .contains("took longer")
    );
}

/// #203 review: a planned shutdown can wait for the records still on
/// their way to the ledger and the audit log.
#[tokio::test]
async fn drain_waits_for_records_on_their_way() {
    let rig = rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    let gate = Arc::new(Notify::new());
    *rig.ledger.gate.lock().unwrap() = Some(Arc::clone(&gate));
    ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert!(
        !rig.metering.drain(Duration::from_millis(50)).await,
        "the ledger has not taken it"
    );
    gate.notify_one();
    assert!(rig.metering.drain(Duration::from_secs(1)).await);
    assert_eq!(rig.ledger.records().len(), 1);
    assert!(rig.metering.audit.drain(Duration::from_secs(1)).await);
    assert_eq!(rig.audit.of("model.request").len(), 1);
}

/// `andromedad`'s sessions, as T02 would judge them.
#[derive(Default)]
struct FakeSessions {
    verdicts: Mutex<HashMap<andromeda_core::SessionId, SessionVerdict>>,
    calls: AtomicUsize,
    /// Who named each session asked about.
    named_by: Mutex<Vec<NamedBy>>,
    /// The store cannot answer.
    unavailable: AtomicBool,
}

impl SessionLookup for FakeSessions {
    fn model_call(
        &self,
        session: andromeda_core::SessionId,
        by: NamedBy,
        _: &ProviderId,
        _: Option<&str>,
        _: Option<andromeda_core::ModelPurpose>,
        _: DateTime<Utc>,
    ) -> Result<SessionVerdict, LookupError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.named_by.lock().unwrap().push(by);
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(LookupError::Unavailable(
                "the session store is unreadable".to_owned(),
            ));
        }
        self.verdicts
            .lock()
            .unwrap()
            .get(&session)
            .cloned()
            .ok_or_else(|| LookupError::Refused("no such open session".to_owned()))
    }
}

fn session_rig(budgets: Budgets, config: &GatewayConfig) -> (Rig, Arc<FakeSessions>) {
    let sessions = Arc::new(FakeSessions::default());
    let rig = rig_full(
        budgets,
        config,
        crate::audit::WRITE_TIMEOUT,
        Some(Arc::clone(&sessions) as Arc<dyn SessionLookup>),
    );
    (rig, sessions)
}

/// T05-16 (§4.7 mode A): a request that names its session is judged by
/// T02 for that session and counted for it, with its origin's day budget
/// and its grants, but not the budget of requests without a session.
#[tokio::test]
async fn a_session_request_is_judged_and_counted_for_its_session() {
    let (rig, sessions) = session_rig(
        Budgets {
            unattributed_daily: requests(0),
            origin_daily: [("channel".to_owned(), requests(1))].into(),
            ..Budgets::default()
        },
        &GatewayConfig::default(),
    );
    let session = andromeda_core::SessionId::new();
    let grant = andromeda_core::CapabilityId::new();
    sessions.verdicts.lock().unwrap().insert(
        session,
        SessionVerdict::Allow {
            origin: Some("channel".to_owned()),
            grants: vec![grant],
        },
    );
    let models = models(ROUTES, None);
    let text = session.to_string();
    let headers = [
        ("x-andromeda-session", text.as_str()),
        ("x-andromeda-purpose", "plan"),
    ];
    // Not a routed model: in a session T02 decides, not the routes.
    let ask_session = Ask {
        headers: &headers,
        ..chat("claude-unrouted")
    };
    let answer = ask(&rig.metering, admitted(&models, &ask_session)).await;
    assert_eq!(answer.status, 200, "{}", answer.body);
    let record = rig.ledger.records().pop().unwrap();
    assert_eq!(
        record.attribution,
        Attribution::Session {
            session,
            origin: Some("channel".to_owned()),
            grants: vec![grant],
        }
    );
    assert_eq!(record.origin.as_deref(), Some("channel"));
    let audited = rig.audit.of("model.request").pop().unwrap();
    assert_eq!(audited.session, Some(session));
    assert_eq!(audited.data["attribution"], "session");
    assert_eq!(audited.data["session"], text);
    assert_eq!(audited.data["purpose"], "plan");
    // The origin's day budget (1) now refuses the next one.
    let second = ask(&rig.metering, admitted(&models, &ask_session)).await;
    assert_eq!(second.status, 429);
    assert_eq!(second.body["details"]["scope"], "origin_day");
    assert_eq!(second.body["details"]["origin"], "channel");
}

/// Adversarial (§4.7): a header that names no valid session is refused,
/// never taken as "no session", so a wrong header cannot slip a request
/// past its session's budget; nothing is forwarded or charged.
#[tokio::test]
async fn a_wrong_session_header_is_refused_never_dropped() {
    let (rig, _sessions) = session_rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    let unknown = andromeda_core::SessionId::new().to_string();
    for value in [unknown.as_str(), "not-a-session", ""] {
        let headers = [("x-andromeda-session", value)];
        let request = Ask {
            headers: &headers,
            ..chat("claude-a")
        };
        let answer = ask(&rig.metering, admitted(&models, &request)).await;
        assert_eq!(
            (answer.status, &answer.body["details"]["reason"]),
            (403, &json!("session_invalid")),
            "{value:?}"
        );
    }
    assert_eq!(rig.upstream.calls.load(Ordering::SeqCst), 0);
    assert_eq!(rig.ledger.records().len(), 0);
    let headers = [
        ("x-andromeda-session", unknown.as_str()),
        ("x-andromeda-purpose", "dreaming"),
    ];
    let request = Ask {
        headers: &headers,
        ..chat("claude-a")
    };
    let answer = ask(&rig.metering, admitted(&models, &request)).await;
    assert_eq!(
        (answer.status, &answer.body["details"]["reason"]),
        (400, &json!("purpose"))
    );
}

/// T02's refusals keep its reason: a session budget used up is a 429 with
/// T02's details and one `budget.exceeded` for the session; anything else
/// is a 403. The provider's own whitelist holds before T02 is asked.
#[tokio::test]
async fn t02_refusals_keep_their_reason() {
    let (rig, sessions) = session_rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    let spent = andromeda_core::SessionId::new();
    let barred = andromeda_core::SessionId::new();
    let details: serde_json::Map<String, Value> = [
        ("scope".to_owned(), json!("session")),
        ("key".to_owned(), json!(spent.to_string())),
        ("dimension".to_owned(), json!("tokens_out")),
        ("limit".to_owned(), json!(5_000_000)),
        ("used".to_owned(), json!(5_000_001)),
    ]
    .into_iter()
    .collect();
    sessions.verdicts.lock().unwrap().extend([
        (
            spent,
            SessionVerdict::Deny {
                code: "budget_exhausted".to_owned(),
                message: "the session's tokens_out budget is used up".to_owned(),
                details: Some(details),
            },
        ),
        (
            barred,
            SessionVerdict::Deny {
                code: "model_not_granted".to_owned(),
                message: "the envelope does not allow this model".to_owned(),
                details: None,
            },
        ),
    ]);
    // `admitted` copies the headers, so they need only live for the call.
    let ask_as = |session: &andromeda_core::SessionId, model: &str| {
        let text = session.to_string();
        let headers = [("x-andromeda-session", text.as_str())];
        admitted(
            &models,
            &Ask {
                headers: &headers,
                ..chat(model)
            },
        )
    };
    for _ in 0..2 {
        let answer = ask(&rig.metering, ask_as(&spent, "claude-a")).await;
        assert_eq!(answer.status, 429);
        assert_eq!(answer.body["error"], "budget_exhausted");
        assert_eq!(answer.body["details"]["reason"], "budget_exhausted");
        assert_eq!(answer.body["details"]["scope"], "session");
    }
    let answer = ask(&rig.metering, ask_as(&barred, "claude-a")).await;
    assert_eq!(
        (answer.status, &answer.body["details"]["reason"]),
        (403, &json!("model_not_granted"))
    );
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let exceeded = rig.audit.of("budget.exceeded");
    assert_eq!(exceeded.len(), 1, "once per scope, key and dimension");
    assert_eq!(exceeded[0].session, Some(spent));
    assert_eq!(exceeded[0].data["scope"], "session");
    let refused = rig.audit.of("model.request");
    assert!(
        refused
            .iter()
            .any(|entry| entry.data["reason"] == "model_not_granted")
    );
    // The provider's own whitelist first: T02 is not asked.
    let asked = sessions.calls.load(Ordering::SeqCst);
    let answer = ask(&rig.metering, ask_as(&spent, "gpt-elsewhere")).await;
    assert_eq!(
        (answer.status, &answer.body["details"]["reason"]),
        (403, &json!("model_not_allowed"))
    );
    assert_eq!(sessions.calls.load(Ordering::SeqCst), asked);
    assert_eq!(rig.upstream.calls.load(Ordering::SeqCst), 0);
}

/// `[gateway] require_session` (after L8): a request without a session is
/// refused; the gateway's own probes are not requests of a session.
#[tokio::test]
async fn require_session_refuses_requests_without_one() {
    let config = GatewayConfig {
        require_session: true,
        ..GatewayConfig::default()
    };
    let (rig, sessions) = session_rig(Budgets::default(), &config);
    let models = models(ROUTES, None);
    let answer = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(
        (answer.status, &answer.body["details"]["reason"]),
        (403, &json!("session_required"))
    );
    let session = andromeda_core::SessionId::new();
    sessions.verdicts.lock().unwrap().insert(
        session,
        SessionVerdict::Allow {
            origin: None,
            grants: Vec::new(),
        },
    );
    let text = session.to_string();
    let headers = [("x-andromeda-session", text.as_str())];
    let named = Ask {
        headers: &headers,
        ..chat("claude-a")
    };
    assert_eq!(
        ask(&rig.metering, admitted(&models, &named)).await.status,
        200
    );
    let mut probe = chat("claude-a");
    probe.token.label = TokenLabel::Probe;
    let response = rig
        .metering
        .probe(admitted(&models, &probe), Principal::Operator)
        .await;
    assert_eq!(response.status().as_u16(), 200);
}

/// T05-14 (#213 review): a reload's budgets apply to the next request at
/// once, and the requests in flight still count against them; the counts
/// are not reset with the limits.
#[tokio::test]
async fn new_budgets_apply_at_once_and_in_flight_requests_still_count() {
    let rig = Arc::new(rig(
        Budgets {
            daily: requests(1),
            ..Budgets::default()
        },
        &GatewayConfig::default(),
    ));
    let models = models(ROUTES, None);
    let hold = Arc::new(Notify::new());
    let first = held(&rig, &models, &chat("claude-a"), &hold).await;
    let refused = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(refused.status, 429, "one in flight uses up a budget of one");
    rig.metering.set_budgets(Budgets {
        daily: requests(2),
        ..Budgets::default()
    });
    let second = held(&rig, &models, &chat("claude-a"), &hold).await;
    let third = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(
        third.status, 429,
        "both in flight count against the new two"
    );
    assert_eq!(third.body["details"]["used"], 2);
    rig.metering.set_budgets(Budgets::default());
    let free = ask(&rig.metering, admitted(&models, &chat("claude-a"))).await;
    assert_eq!(free.status, 200, "no limit any more");
    hold.notify_waiters();
    assert_eq!(first.await.unwrap(), 200);
    assert_eq!(second.await.unwrap(), 200);
}

/// Adversarial (#216 review): a heartbeat run's token cannot name a session
/// of another origin (or none) to escape the heartbeat day budget; naming a
/// heartbeat session keeps it. andromedad is told which token named the
/// session, to refuse one it may not name.
#[tokio::test]
async fn a_heartbeat_token_keeps_its_origin_whatever_session_it_names() {
    let (rig, sessions) = session_rig(
        Budgets {
            origin_daily: [("heartbeat".to_owned(), requests(1))].into(),
            ..Budgets::default()
        },
        &GatewayConfig::default(),
    );
    let models = models(ROUTES, None);
    let chat_session = andromeda_core::SessionId::new();
    let bare_session = andromeda_core::SessionId::new();
    let beat_session = andromeda_core::SessionId::new();
    sessions.verdicts.lock().unwrap().extend([
        (
            chat_session,
            SessionVerdict::Allow {
                origin: Some("channel".to_owned()),
                grants: Vec::new(),
            },
        ),
        (
            bare_session,
            SessionVerdict::Allow {
                origin: None,
                grants: Vec::new(),
            },
        ),
        (
            beat_session,
            SessionVerdict::Allow {
                origin: Some("heartbeat".to_owned()),
                grants: Vec::new(),
            },
        ),
    ]);
    let token = heartbeat(None);
    let as_beat = |session: &andromeda_core::SessionId| {
        let text = session.to_string();
        let headers = [("x-andromeda-session", text.as_str())];
        admitted(
            &models,
            &Ask {
                headers: &headers,
                token: token.clone(),
                ..chat("claude-a")
            },
        )
    };
    for session in [chat_session, bare_session] {
        let answer = ask(&rig.metering, as_beat(&session)).await;
        assert_eq!(
            (answer.status, &answer.body["details"]["reason"]),
            (403, &json!("session_invalid")),
            "{session}"
        );
    }
    assert_eq!(rig.upstream.calls.load(Ordering::SeqCst), 0);
    assert_eq!(rig.ledger.records().len(), 0);
    let first = ask(&rig.metering, as_beat(&beat_session)).await;
    assert_eq!(first.status, 200, "{}", first.body);
    let second = ask(&rig.metering, as_beat(&beat_session)).await;
    assert_eq!(second.status, 429);
    assert_eq!(second.body["details"]["scope"], "origin_day");
    assert_eq!(second.body["details"]["origin"], "heartbeat");
    // Allowed by andromedad, refused by the gateway's own budget: still the
    // session's, in both records (#216 re-review).
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let refused = rig
        .audit
        .of("model.request")
        .into_iter()
        .find(|entry| entry.data["status"] == 429)
        .unwrap();
    assert_eq!(refused.session, Some(beat_session));
    assert_eq!(refused.data["attribution"], "session");
    let exceeded = rig.audit.of("budget.exceeded");
    assert_eq!(exceeded.len(), 1);
    assert_eq!(exceeded[0].session, Some(beat_session));
    let named = sessions.named_by.lock().unwrap().clone();
    assert!(
        named
            .iter()
            .all(|by| by.label == TokenLabel::Heartbeat && by.token == token.id),
        "{named:?}"
    );
}

/// #216 review: a refusal is audited as a session's only once andromedad
/// confirmed it (T02's verdict); before that the header is only what was
/// claimed. A lookup andromedad cannot answer is 503, not a refusal of the
/// session.
#[tokio::test]
async fn only_a_confirmed_session_is_audited_as_one() {
    let (rig, sessions) = session_rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    let someone_elses = andromeda_core::SessionId::new();
    let barred = andromeda_core::SessionId::new();
    sessions.verdicts.lock().unwrap().insert(
        barred,
        SessionVerdict::Deny {
            code: "model_not_granted".to_owned(),
            message: "the envelope does not allow this model".to_owned(),
            details: None,
        },
    );
    let ask_as = |session: &andromeda_core::SessionId| {
        let text = session.to_string();
        let headers = [
            ("x-andromeda-session", text.as_str()),
            ("x-andromeda-purpose", "<script>"),
        ];
        admitted(
            &models,
            &Ask {
                headers: &headers,
                ..chat("claude-a")
            },
        )
    };
    let refused = ask(&rig.metering, ask_as(&someone_elses)).await;
    assert_eq!(
        refused.status, 400,
        "an unreadable purpose is refused first"
    );
    let text = someone_elses.to_string();
    let headers = [("x-andromeda-session", text.as_str())];
    let claimed = Ask {
        headers: &headers,
        ..chat("claude-a")
    };
    let refused = ask(&rig.metering, admitted(&models, &claimed)).await;
    assert_eq!(refused.body["details"]["reason"], "session_invalid");
    let barred_text = barred.to_string();
    let headers = [("x-andromeda-session", barred_text.as_str())];
    let denied = Ask {
        headers: &headers,
        ..chat("claude-a")
    };
    let answer = ask(&rig.metering, admitted(&models, &denied)).await;
    assert_eq!(answer.body["details"]["reason"], "model_not_granted");
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let entries = rig.audit.of("model.request");
    let invalid = entries
        .iter()
        .find(|entry| entry.data["reason"] == "session_invalid")
        .unwrap();
    assert_eq!(invalid.session, None);
    assert_eq!(invalid.data["attribution"], "unattributed");
    assert_eq!(invalid.data["claimed_session"], text);
    let confirmed = entries
        .iter()
        .find(|entry| entry.data["reason"] == "model_not_granted")
        .unwrap();
    assert_eq!(confirmed.session, Some(barred));
    assert_eq!(confirmed.data["claimed_session"], Value::Null);
    assert!(
        entries.iter().all(|entry| entry.data["purpose"].is_null()),
        "a purpose that is not T02's name is not written"
    );

    sessions.unavailable.store(true, Ordering::SeqCst);
    let answer = ask(&rig.metering, admitted(&models, &denied)).await;
    assert_eq!(
        (answer.status, &answer.body["details"]["reason"]),
        (503, &json!("session_lookup"))
    );
}

/// #216 review: T02's `budget_exhausted` may carry no details; each
/// session's is still audited once, not only the first session's.
#[tokio::test]
async fn each_sessions_used_up_budget_is_audited() {
    let (rig, sessions) = session_rig(Budgets::default(), &GatewayConfig::default());
    let models = models(ROUTES, None);
    let first = andromeda_core::SessionId::new();
    let second = andromeda_core::SessionId::new();
    for session in [first, second] {
        sessions.verdicts.lock().unwrap().insert(
            session,
            SessionVerdict::Deny {
                code: "budget_exhausted".to_owned(),
                message: "the session's budget is used up".to_owned(),
                details: None,
            },
        );
    }
    for session in [first, second, first] {
        let text = session.to_string();
        let headers = [("x-andromeda-session", text.as_str())];
        let request = Ask {
            headers: &headers,
            ..chat("claude-a")
        };
        assert_eq!(
            ask(&rig.metering, admitted(&models, &request)).await.status,
            429
        );
    }
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let exceeded: Vec<Option<andromeda_core::SessionId>> = rig
        .audit
        .of("budget.exceeded")
        .iter()
        .map(|entry| entry.session)
        .collect();
    assert_eq!(exceeded, [Some(first), Some(second)]);
}
