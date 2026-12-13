//! G12 (T05 §4.8.2, §4.8.3): which budgets apply to a request, what they
//! have used (the ledger's totals plus the requests in flight), and the
//! in-flight count a request holds until its usage is in the ledger.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, PoisonError};

use andromeda_core::{Budget, BudgetDimension, Usage};
use chrono::{DateTime, Datelike as _, NaiveDate, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::{Attribution, UsageLedger};
use crate::proxy::Refusal;
use crate::token::{TokenLabel, TokenMatch};

/// The gateway's budgets from `harness.toml` (F05), converted by
/// `andromedad`. Every absent limit is unlimited.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Budgets {
    /// `[budget.daily]`, per UTC day.
    pub daily: Budget,
    /// `[budget.monthly]`, per UTC month.
    pub monthly: Budget,
    /// `[budget.unattributed_daily]`: requests without a session, per day.
    pub unattributed_daily: Budget,
    /// `[budget.origin_daily.<origin>]`, per day.
    pub origin_daily: BTreeMap<String, Budget>,
}

/// A ledger total (T03 `LedgerKey`, which `andromedad` maps this to).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LedgerKey {
    Day(NaiveDate),
    Month { year: i32, month: u32 },
    UnattributedDay(NaiveDate),
    OriginDay(String, NaiveDate),
}

/// What a request's in-flight count is kept under: the kind of scope, not
/// its window. A request is recorded in the window where it completes, so
/// while it is in flight it counts in its admission window and in every
/// later one a check looks at (#201 review: across midnight and the month).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum CountKey {
    Day,
    Month,
    UnattributedDay,
    OriginDay(String),
    /// A token's own budget: its use lives in memory only (§4.8.2).
    Token(Uuid),
}

/// The gateway's own counts.
#[derive(Debug, Default)]
pub(super) struct Counts {
    in_flight: HashMap<CountKey, u64>,
    /// The use of tokens that have a budget of their own.
    tokens: HashMap<Uuid, Usage>,
}

impl Counts {
    pub(super) fn forget_token(&mut self, id: Uuid) {
        self.tokens.remove(&id);
    }
}

/// One budget that applies to a request.
#[derive(Debug, Clone)]
pub(super) struct Scope {
    /// `details.scope`: `day`, `month`, `unattributed_day`, `origin_day`,
    /// `token`.
    name: &'static str,
    /// `details.key`: the day, the month, or the token id.
    key: String,
    origin: Option<String>,
    count: CountKey,
    /// The ledger total it is checked against; `None` for a token.
    ledger: Option<LedgerKey>,
    budget: Budget,
    /// When the window starts again; `None` for a token's budget, which
    /// lasts as long as the token.
    resets_at: Option<DateTime<Utc>>,
}

/// The F05 origin the gateway can tell without a session: a heartbeat
/// token's requests are `heartbeat` (§4.8.2).
#[must_use]
pub(super) fn origin_of(token: &TokenMatch) -> Option<&'static str> {
    match token.label {
        TokenLabel::Heartbeat => Some("heartbeat"),
        TokenLabel::Lisa | TokenLabel::Probe => None,
    }
}

/// The scopes of a request counted at `now` (§4.8.2): day and month always,
/// the unattributed day without a session, the origin's day where the
/// origin is known, and the token's own budget if it has one.
pub(super) fn scopes(
    budgets: &Budgets,
    attribution: &Attribution,
    origin: Option<&str>,
    token: &TokenMatch,
    now: DateTime<Utc>,
) -> Vec<Scope> {
    let today = now.date_naive();
    let tomorrow = today
        .succ_opt()
        .map(|day| day.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc());
    let (year, month) = (today.year(), today.month());
    let next_month = if month == 12 {
        NaiveDate::from_ymd_opt(year + 1, 1, 1)
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1)
    }
    .map(|day| day.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc());
    let day_key = today.format("%Y-%m-%d").to_string();
    let mut scopes = vec![
        Scope {
            name: "day",
            key: day_key.clone(),
            origin: None,
            count: CountKey::Day,
            ledger: Some(LedgerKey::Day(today)),
            budget: budgets.daily.clone(),
            resets_at: tomorrow,
        },
        Scope {
            name: "month",
            key: format!("{year:04}-{month:02}"),
            origin: None,
            count: CountKey::Month,
            ledger: Some(LedgerKey::Month { year, month }),
            budget: budgets.monthly.clone(),
            resets_at: next_month,
        },
    ];
    match attribution {
        // A session's own budget is T02's (its verdict); the unattributed
        // day is for requests without one.
        Attribution::Session { .. } => {}
        Attribution::Unattributed { .. } => scopes.push(Scope {
            name: "unattributed_day",
            key: day_key.clone(),
            origin: None,
            count: CountKey::UnattributedDay,
            ledger: Some(LedgerKey::UnattributedDay(today)),
            budget: budgets.unattributed_daily.clone(),
            resets_at: tomorrow,
        }),
    }
    if let Some(origin) = origin {
        scopes.push(Scope {
            name: "origin_day",
            key: day_key,
            origin: Some(origin.to_owned()),
            count: CountKey::OriginDay(origin.to_owned()),
            ledger: Some(LedgerKey::OriginDay(origin.to_owned(), today)),
            budget: budgets
                .origin_daily
                .get(origin)
                .cloned()
                .unwrap_or_default(),
            resets_at: tomorrow,
        });
    }
    if let Some(budget) = &token.budget {
        scopes.push(Scope {
            name: "token",
            key: token.id.to_string(),
            origin: None,
            count: CountKey::Token(token.id),
            ledger: None,
            budget: budget.clone(),
            resets_at: None,
        });
    }
    scopes
}

/// The first scope whose budget limits cost: a request for a model
/// without a price would spend it uncounted (§4.8.3 `unpriced_model`).
pub(super) fn cost_limited(scopes: &[Scope]) -> Option<&Scope> {
    scopes
        .iter()
        .find(|scope| scope.budget.cost_usd_micros.is_some())
}

/// A request's place in the in-flight counts, given back when dropped:
/// after its usage is in the ledger, or when it ends without any.
#[derive(Debug)]
pub(super) struct InFlight {
    counts: Arc<Mutex<Counts>>,
    keys: Vec<CountKey>,
}

impl InFlight {
    /// Adds a finished request's use to its token's budget, if the token
    /// has one. Done before the in-flight count goes back, so the request
    /// counts in one place or both, never in neither.
    pub(super) fn settle_token(&self, usage: &Usage) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        for key in &self.keys {
            if let CountKey::Token(id) = key {
                let used = counts.tokens.entry(*id).or_default();
                *used = used.saturating_add(usage);
            }
        }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        for key in &self.keys {
            if let Some(count) = counts.in_flight.get_mut(key) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.in_flight.remove(key);
                }
            }
        }
    }
}

/// G12: refuses the request if a budget is used up, counting the requests
/// in flight; otherwise counts it in flight. Check and count happen under
/// one lock, so `requests` is exact under concurrency (§4.8.3).
///
/// # Errors
/// 429 `budget_exhausted` with the scope, key, dimension, limit, use and
/// (for a window) `resets_at` and `retry-after`; 500 `internal_error`
/// (`ledger_totals`) when the ledger answers fewer totals than asked: a
/// budget is never taken as unused because the ledger did not say.
pub(super) fn precheck(
    counts: &Arc<Mutex<Counts>>,
    ledger: &dyn UsageLedger,
    scopes: &[Scope],
    now: DateTime<Utc>,
) -> Result<InFlight, Refusal> {
    let mut guard = counts.lock().unwrap_or_else(PoisonError::into_inner);
    let limited: Vec<&Scope> = scopes
        .iter()
        .filter(|scope| scope.budget != Budget::default())
        .collect();
    let keys: Vec<LedgerKey> = limited
        .iter()
        .filter_map(|scope| scope.ledger.clone())
        .collect();
    let totals = if keys.is_empty() {
        Vec::new()
    } else {
        ledger.totals(&keys)
    };
    if totals.len() != keys.len() {
        return Err(Refusal::new(
            500,
            "internal_error",
            "the usage ledger did not give a total for every budget",
        )
        .with_reason("ledger_totals"));
    }
    let mut totals = totals.into_iter();
    for scope in limited {
        let mut used = match (&scope.ledger, &scope.count) {
            (Some(_), _) => totals.next().unwrap_or_default(),
            (None, CountKey::Token(id)) => guard.tokens.get(id).cloned().unwrap_or_default(),
            (None, _) => Usage::default(),
        };
        used.requests = used
            .requests
            .saturating_add(guard.in_flight.get(&scope.count).copied().unwrap_or(0));
        if let Some(dimension) = scope.budget.exhausted_by(&used) {
            return Err(exhausted(scope, dimension, &used, now));
        }
    }
    for scope in scopes {
        *guard.in_flight.entry(scope.count.clone()).or_default() += 1;
    }
    Ok(InFlight {
        counts: Arc::clone(counts),
        keys: scopes.iter().map(|scope| scope.count.clone()).collect(),
    })
}

/// The JSON name of a dimension, with its limit and use.
fn dimension(
    dimension: BudgetDimension,
    budget: &Budget,
    used: &Usage,
) -> (&'static str, u64, u64) {
    let (name, limit, used) = match dimension {
        BudgetDimension::Uses => ("uses", budget.uses, used.uses),
        BudgetDimension::Requests => ("requests", budget.requests, used.requests),
        BudgetDimension::TokensIn => ("tokens_in", budget.tokens_in, used.tokens_in),
        BudgetDimension::TokensOut => ("tokens_out", budget.tokens_out, used.tokens_out),
        BudgetDimension::CostUsdMicros => (
            "cost_usd_micros",
            budget.cost_usd_micros,
            used.cost_usd_micros,
        ),
        BudgetDimension::WallSeconds => ("wall_seconds", budget.wall_seconds, used.wall_seconds),
        BudgetDimension::CpuSeconds => ("cpu_seconds", budget.cpu_seconds, used.cpu_seconds),
        BudgetDimension::EgressBytes => ("egress_bytes", budget.egress_bytes, used.egress_bytes),
    };
    (name, limit.unwrap_or(0), used)
}

fn scope_details(scope: &Scope) -> Map<String, Value> {
    let mut details = Map::new();
    details.insert("scope".to_owned(), json!(scope.name));
    details.insert("key".to_owned(), json!(scope.key));
    if let Some(origin) = &scope.origin {
        details.insert("origin".to_owned(), json!(origin));
    }
    details
}

fn exhausted(scope: &Scope, which: BudgetDimension, used: &Usage, now: DateTime<Utc>) -> Refusal {
    let (name, limit, used) = dimension(which, &scope.budget, used);
    let mut details = scope_details(scope);
    details.insert("dimension".to_owned(), json!(name));
    details.insert("limit".to_owned(), json!(limit));
    details.insert("used".to_owned(), json!(used));
    // F05 §3.5's wording.
    let whose = match scope.name {
        "day" => "daily".to_owned(),
        "month" => "monthly".to_owned(),
        "unattributed_day" => "daily unattributed".to_owned(),
        "origin_day" => format!("daily {}", scope.origin.as_deref().unwrap_or("origin")),
        _ => "this run's".to_owned(),
    };
    let mut message = format!("{whose} {name} budget exhausted ({used} / {limit})");
    let mut refusal = Refusal::new(429, "budget_exhausted", String::new());
    if let Some(resets_at) = scope.resets_at {
        let at = resets_at.to_rfc3339_opts(SecondsFormat::Secs, true);
        let _ = write!(message, "; resets at {at}");
        details.insert("resets_at".to_owned(), json!(at));
        let seconds = (resets_at - now).num_seconds().max(1);
        refusal = refusal.with_retry_after(u64::try_from(seconds).unwrap_or(1));
    }
    message.push_str(
        ".\nOperator: \"andromeda usage\" shows details; raising the budget needs confirmation in the console.",
    );
    refusal.message = message;
    refusal.with_details(details)
}

/// §4.8.3: a cost budget applies, and the model has no price.
pub(super) fn unpriced(scope: &Scope, provider: &str, model: Option<&str>) -> Refusal {
    let mut details = scope_details(scope);
    details.insert("dimension".to_owned(), json!("cost_usd_micros"));
    details.insert("provider".to_owned(), json!(provider));
    let model = model.map(crate::audit::clip);
    details.insert("model".to_owned(), json!(model));
    Refusal::new(
        429,
        "budget_exhausted",
        format!(
            "a cost budget applies and model \"{}\" of provider \"{provider}\" has no price. \
             Operator: add a [[price]] row to the providers overlay, or set unpriced = \"allow\" under [pricing]",
            model.as_deref().unwrap_or("")
        ),
    )
    .with_reason("unpriced_model")
    .with_details(details)
}

/// One global budget, for `GET /v2/usage` (§4.11.4).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BudgetReport {
    /// `day`, `month`, `unattributed_day` or `origin_day`.
    pub scope: &'static str,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// The finite limits only.
    pub limit: BTreeMap<&'static str, u64>,
    /// Every dimension of T01 `Usage`; requests in flight count in
    /// `requests`.
    pub used: BTreeMap<&'static str, u64>,
    /// The first dimension used up, if any.
    pub exhausted: Option<&'static str>,
    pub resets_at: Option<String>,
}

/// The finite dimensions of `budget`, by JSON name.
fn finite(budget: &Budget) -> BTreeMap<&'static str, u64> {
    [
        ("uses", budget.uses),
        ("requests", budget.requests),
        ("tokens_in", budget.tokens_in),
        ("tokens_out", budget.tokens_out),
        ("cost_usd_micros", budget.cost_usd_micros),
        ("wall_seconds", budget.wall_seconds),
        ("cpu_seconds", budget.cpu_seconds),
        ("egress_bytes", budget.egress_bytes),
    ]
    .into_iter()
    .filter_map(|(name, limit)| limit.map(|limit| (name, limit)))
    .collect()
}

/// The global budgets that have a limit, with their use at `now`.
/// The ledger gave fewer totals than were asked for (#201's rule: fail
/// closed, never "nothing used").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortTotals;

/// The budgets' state for `GET /v2/usage`. The in-flight counts are locked
/// before the ledger is read, as `precheck` does: a request settling in
/// between is then counted (perhaps twice), never missed (#212 review).
///
/// # Errors
/// [`ShortTotals`] when the ledger answers fewer totals than asked.
pub(super) fn report(
    budgets: &Budgets,
    counts: &Arc<Mutex<Counts>>,
    ledger: &dyn UsageLedger,
    now: DateTime<Utc>,
) -> Result<Vec<BudgetReport>, ShortTotals> {
    let today = now.date_naive();
    let day = today.format("%Y-%m-%d").to_string();
    let (year, month) = (today.year(), today.month());
    let tomorrow = today
        .succ_opt()
        .map(|day| day.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc());
    let next_month = if month == 12 {
        NaiveDate::from_ymd_opt(year + 1, 1, 1)
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1)
    }
    .map(|day| day.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc());
    // (scope, key, origin, in-flight key, ledger key, budget, resets)
    let mut scopes = vec![
        (
            "day",
            day.clone(),
            None,
            Some(CountKey::Day),
            LedgerKey::Day(today),
            &budgets.daily,
            tomorrow,
        ),
        (
            "month",
            format!("{year:04}-{month:02}"),
            None,
            Some(CountKey::Month),
            LedgerKey::Month { year, month },
            &budgets.monthly,
            next_month,
        ),
        (
            "unattributed_day",
            day.clone(),
            None,
            Some(CountKey::UnattributedDay),
            LedgerKey::UnattributedDay(today),
            &budgets.unattributed_daily,
            tomorrow,
        ),
    ];
    for (origin, budget) in &budgets.origin_daily {
        let in_flight = Some(CountKey::OriginDay(origin.clone()));
        scopes.push((
            "origin_day",
            day.clone(),
            Some(origin.clone()),
            in_flight,
            LedgerKey::OriginDay(origin.clone(), today),
            budget,
            tomorrow,
        ));
    }
    scopes.retain(|scope| *scope.5 != Budget::default());
    let keys: Vec<LedgerKey> = scopes.iter().map(|scope| scope.4.clone()).collect();
    let guard = counts.lock().unwrap_or_else(PoisonError::into_inner);
    let totals = if keys.is_empty() {
        Vec::new()
    } else {
        ledger.totals(&keys)
    };
    if totals.len() < keys.len() {
        return Err(ShortTotals);
    }
    Ok(scopes
        .into_iter()
        .enumerate()
        .map(
            |(index, (scope, key, origin, count, _, budget, resets_at))| {
                let mut used = totals[index].clone();
                if let Some(count) = count {
                    used.requests = used
                        .requests
                        .saturating_add(guard.in_flight.get(&count).copied().unwrap_or(0));
                }
                BudgetReport {
                    scope,
                    key,
                    origin,
                    limit: finite(budget),
                    exhausted: budget
                        .exhausted_by(&used)
                        .map(|which| dimension(which, budget, &used).0),
                    // Every dimension a limit can name, so `exhausted`
                    // always points at one of these.
                    used: [
                        ("uses", used.uses),
                        ("requests", used.requests),
                        ("tokens_in", used.tokens_in),
                        ("tokens_out", used.tokens_out),
                        ("cost_usd_micros", used.cost_usd_micros),
                        ("wall_seconds", used.wall_seconds),
                        ("cpu_seconds", used.cpu_seconds),
                        ("egress_bytes", used.egress_bytes),
                    ]
                    .into(),
                    resets_at: resets_at.map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true)),
                }
            },
        )
        .collect())
}
