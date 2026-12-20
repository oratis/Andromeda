//! The read-only model endpoints (T05 §4.11.1, §4.11.2, §4.11.4; T05-13):
//! `GET /v2/models/providers`, `GET /v2/models/routes` and `GET
//! /v2/usage`, as the JSON `andromedad` answers them with. None of them
//! carries a key or a token: providers name their secret and whether it is
//! stored; `lisa_env` lists model names only.

use std::collections::{BTreeMap, BTreeSet};

use andromeda_core::{ModelPurpose, Principal, ProviderId, SecretName, SessionId};
use chrono::{DateTime, Duration, DurationRound as _, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{Value, json};

use crate::meter::{BudgetReport, Metering, UsageBy, UsageQuery, UsageRow};
use crate::registry::{
    CompiledModels, Finding, LisaModelEnv, ModelPattern, NetworkClass, ProviderSource, Tier,
};
use crate::secrets::api::ApiError;
use crate::secrets::{ProbeErrorRecord, SecretStore};

/// `GET /v2/models/providers` (§4.11.1), the wire DTO (00 §8).
#[derive(Debug, Serialize)]
pub struct ProvidersView {
    pub generation: u64,
    pub pricing_enabled: bool,
    pub providers: Vec<ProviderView>,
    /// Why only the built-in layer runs (§4.12), when the overlay failed.
    pub degraded: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ProviderView {
    pub id: ProviderId,
    pub display_name: String,
    pub family: &'static str,
    pub source: ProviderSource,
    pub overridden: Vec<&'static str>,
    pub enabled: bool,
    pub gateway_path: String,
    pub base_url: String,
    pub network: NetworkClass,
    pub secret: Option<SecretName>,
    /// Whether the key is stored; `null` for a provider that needs none.
    pub secret_present: Option<bool>,
    pub models: Vec<String>,
    pub suggested: SuggestedView,
    /// The key's last probe, when it was of this provider.
    pub last_probe: Option<LastProbeView>,
}

#[derive(Debug, Serialize)]
pub struct SuggestedView {
    pub strong: Option<String>,
    pub small: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LastProbeView {
    pub at: String,
    pub ok: bool,
    pub http_status: Option<u16>,
    pub latency_ms: Option<u64>,
    pub error: Option<ProbeErrorRecord>,
}

/// `GET /v2/models/routes` (§4.11.2), the wire DTO.
#[derive(Debug, Serialize)]
pub struct RoutesView {
    pub generation: u64,
    pub routes: Vec<RouteView>,
    pub fallback: Vec<TargetView>,
    pub allow: Vec<AllowView>,
    pub model_grants: Vec<GrantView>,
    pub lisa_env: BTreeMap<&'static str, String>,
    pub lisa_env_digest: String,
    pub warnings: Vec<WarningView>,
}

#[derive(Debug, Serialize)]
pub struct RouteView {
    pub purpose: ModelPurpose,
    pub provider: ProviderId,
    pub model: String,
    pub lisa_model: String,
    pub tier: Tier,
    pub inherited: bool,
}

#[derive(Debug, Serialize)]
pub struct TargetView {
    pub provider: ProviderId,
    pub model: String,
}

#[derive(Debug, Serialize)]
pub struct AllowView {
    pub provider: ProviderId,
    pub models: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct GrantView {
    pub provider: ProviderId,
    pub models: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct WarningView {
    pub code: String,
    pub message: String,
}

/// `GET /v2/usage` (§4.11.4), the wire DTO.
#[derive(Debug, Serialize)]
pub struct UsageView {
    pub generated_at: String,
    pub window: WindowView,
    pub by: UsageBy,
    pub attribution: &'static str,
    pub pricing_enabled: bool,
    pub budgets: Vec<BudgetReport>,
    pub rows: Vec<UsageRowView>,
    pub totals: TotalsView,
}

#[derive(Debug, Serialize)]
pub struct WindowView {
    pub since: String,
    pub until: String,
}

/// A row; what the ledger does not record is `null`, never 0.
#[derive(Debug, Serialize)]
pub struct UsageRowView {
    pub key: BTreeMap<String, String>,
    pub requests: u64,
    pub failed: Option<u64>,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cache_read_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    pub estimated_requests: Option<u64>,
    /// [`Cost`]: `null` when pricing is off, or when every request was
    /// booked without a price.
    pub cost_usd_micros: Option<u64>,
    /// Requests booked without a price; `null` when the ledger does not
    /// record it.
    pub unpriced_requests: Option<u64>,
    /// The cost does not cover every request: some were booked without a
    /// price (a number is then a lower bound, `null` covers none), or the
    /// ledger does not record which (§4.11.4).
    pub partial: bool,
}

#[derive(Debug, Serialize)]
pub struct TotalsView {
    pub requests: u64,
    pub failed: Option<u64>,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cost_usd_micros: Option<u64>,
    pub unpriced_requests: Option<u64>,
    pub partial: bool,
}

/// What a row's or the totals' cost says (§4.11.4, ADR 0007): no number
/// when the price table is off or nothing was priced; `partial` whenever
/// any request was unpriced, or the ledger cannot say (the ruling: never
/// shown as the whole).
struct Cost {
    cost_usd_micros: Option<u64>,
    partial: bool,
}

impl Cost {
    fn of(priced: bool, requests: u64, cost: u64, unpriced: Option<u64>) -> Self {
        let all_unpriced = unpriced.is_some_and(|n| n > 0 && n >= requests);
        Self {
            cost_usd_micros: (priced && !all_unpriced).then_some(cost),
            // Not recorded counts as some: the cost may leave them out.
            partial: unpriced != Some(0),
        }
    }
}

fn value(view: &impl Serialize) -> Value {
    serde_json::to_value(view).unwrap_or(Value::Null)
}

/// `GET /v2/models/providers` (§4.11.1): every provider of the generation,
/// whether its key is stored and its last probe. `degraded` says why only
/// the built-in layer runs, when the overlay did not compile (§4.12).
#[must_use]
pub fn providers(
    models: &CompiledModels,
    secrets: &SecretStore,
    generation: u64,
    degraded: Option<&str>,
) -> Value {
    let providers = models
        .providers()
        .iter()
        .map(|provider| {
            let meta = provider.secret.as_ref().and_then(|name| secrets.meta(name));
            // A probe of another provider sharing the secret's name is not
            // this provider's (#212 review).
            let last_probe = meta
                .as_ref()
                .and_then(|meta| meta.last_probe.as_ref())
                .filter(|probe| probe.provider == provider.id)
                .map(|probe| LastProbeView {
                    at: time(probe.at),
                    ok: probe.ok,
                    http_status: probe.http_status,
                    latency_ms: probe.latency_ms,
                    error: probe.error.clone(),
                });
            ProviderView {
                id: provider.id.clone(),
                display_name: provider.display_name.clone(),
                family: provider.family.as_str(),
                source: provider.source,
                overridden: provider.overridden.clone(),
                enabled: provider.enabled,
                gateway_path: provider.gateway_path(),
                base_url: provider.base_url.to_string(),
                network: provider.network,
                secret: provider.secret.clone(),
                secret_present: provider.secret.as_ref().map(|_| meta.is_some()),
                models: provider
                    .models
                    .iter()
                    .map(|pattern| ModelPattern::as_str(pattern).to_owned())
                    .collect(),
                suggested: SuggestedView {
                    strong: provider.suggested.strong.clone(),
                    small: provider.suggested.small.clone(),
                },
                last_probe,
            }
        })
        .collect();
    value(&ProvidersView {
        generation,
        pricing_enabled: models.providers().pricing().enabled,
        providers,
        degraded: degraded.map(str::to_owned),
    })
}

/// `GET /v2/models/routes` (§4.11.2): the effective routes, the whitelist
/// T02 gets (`model_grants`), LISA's model variables, and the warnings of
/// the generation's compilation, with `secret_missing` taken from the keys
/// stored now rather than when the generation was compiled.
#[must_use]
pub fn routes(
    models: &CompiledModels,
    findings: &[Finding],
    secrets: &SecretStore,
    env: &LisaModelEnv,
    generation: u64,
) -> Value {
    let compiled = models.routes();
    let grants = models.model_routes();
    let mut warnings: Vec<WarningView> = findings
        .iter()
        .filter(|finding| finding.code != "secret_missing")
        .map(|finding| WarningView {
            code: finding.code.clone(),
            message: finding.message.clone(),
        })
        .collect();
    for (provider, _) in &grants {
        let missing = models
            .providers()
            .get(provider)
            .and_then(|provider| provider.secret.as_ref())
            .is_some_and(|name| secrets.meta(name).is_none());
        if missing {
            warnings.push(WarningView {
                code: "secret_missing".to_owned(),
                message: format!(
                    "provider {provider} has no key; run \"andromeda keys add {provider}\""
                ),
            });
        }
    }
    value(&RoutesView {
        generation,
        routes: compiled
            .routes
            .iter()
            .map(|route| RouteView {
                purpose: route.purpose,
                provider: route.provider.clone(),
                model: route.model.clone(),
                lisa_model: route.lisa_model.clone(),
                tier: route.tier,
                inherited: route.inherited,
            })
            .collect(),
        fallback: compiled
            .fallback
            .iter()
            .map(|target| TargetView {
                provider: target.provider.clone(),
                model: target.model.clone(),
            })
            .collect(),
        allow: compiled
            .allow
            .iter()
            .map(|entry| AllowView {
                provider: entry.provider.clone(),
                models: entry
                    .models
                    .iter()
                    .map(|pattern| pattern.as_str().to_owned())
                    .collect(),
            })
            .collect(),
        model_grants: grants
            .iter()
            .map(|(provider, models)| GrantView {
                provider: provider.clone(),
                models: models.iter().map(ToString::to_string).collect(),
            })
            .collect(),
        lisa_env: env
            .model_vars()
            .into_iter()
            .map(|(name, value)| (name, value.to_owned()))
            .collect(),
        lisa_env_digest: env.digest().to_owned(),
        warnings,
    })
}

fn time(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// The total of a field some rows may not record: `None` as soon as one
/// row does not (ADR 0007, #212 re-review). A sum of the recorded rows
/// alone would read as the total of all of them.
fn total(mut values: impl Iterator<Item = Option<u64>>) -> Option<u64> {
    values.try_fold(0u64, |sum, value| Some(sum.saturating_add(value?)))
}

/// `GET /v2/usage` (§4.11.4) for `caller`, from the raw query string:
/// `by=provider|model|session|day` (default `provider`), `since` and
/// `until` (RFC 3339, widened to whole hours; `since` defaults to the
/// start of `until`'s day, `until` to now) and `session`.
///
/// # Errors
/// 400 `bad_request` for an unknown, repeated or unreadable parameter or
/// an empty window; 403 `forbidden` for a session question by anyone but
/// the operator and the host (an allowlist: every other principal, the
/// tool and the kernel included, #212 review); 400 `bad_request` with
/// `details.reason: "per_session_usage_not_recorded"` for the operator's
/// or the host's when the ledger does not record sessions
/// ([`UsageLedger::records_sessions`]); 500 `internal_error`
/// (`ledger_totals`) when the ledger answers fewer totals than asked; 503
/// `storage_unavailable` when the ledger cannot be read.
pub fn usage(
    metering: &Metering,
    models: &CompiledModels,
    query: Option<&str>,
    caller: Principal,
    now: DateTime<Utc>,
) -> Result<Value, ApiError> {
    let asked = Asked::parse(query.unwrap_or(""))?;
    let sessions = asked.by == UsageBy::Session || asked.session.is_some();
    if sessions && !matches!(caller, Principal::Operator | Principal::Host) {
        return Err(ApiError {
            status: 403,
            code: "forbidden",
            message: "usage by session is for the operator and the host".to_owned(),
            details: None,
        });
    }
    if sessions && !metering.records_sessions() {
        return Err(ApiError {
            status: 400,
            code: "bad_request",
            message: "per-session usage is not recorded in this version".to_owned(),
            details: Some(json!({"reason": "per_session_usage_not_recorded"})),
        });
    }
    let hour = Duration::hours(1);
    let until = asked.until.unwrap_or(now);
    let since = asked
        .since
        .unwrap_or_else(|| until.duration_trunc(Duration::days(1)).unwrap_or(until));
    let since = since.duration_trunc(hour).unwrap_or(since);
    let floor = until.duration_trunc(hour).unwrap_or(until);
    let until = if floor == until { until } else { floor + hour };
    if since >= until {
        return Err(bad("the window is empty: since must come before until"));
    }
    let rows = metering
        .usage_rows(&UsageQuery {
            by: asked.by,
            since,
            until,
            session: asked.session,
        })
        .map_err(|error| ApiError {
            status: 503,
            code: "storage_unavailable",
            message: format!("the usage ledger cannot be read: {error}"),
            details: None,
        })?;
    let budgets = metering.budget_report(now).map_err(|_| ApiError {
        status: 500,
        code: "internal_error",
        message: "the usage ledger answered fewer totals than asked".to_owned(),
        details: Some(json!({"reason": "ledger_totals"})),
    })?;
    let priced = models.providers().pricing().enabled;
    let totals = totals_view(priced, &rows);
    let rows: Vec<UsageRowView> = rows.iter().map(|row| row_view(priced, row)).collect();
    Ok(value(&UsageView {
        generated_at: time(now),
        window: WindowView {
            since: time(since),
            until: time(until),
        },
        by: asked.by,
        // §4.7 limitation 2: the mode in force, not a fixed answer (#216
        // review).
        attribution: if metering.attributes_sessions() {
            "session"
        } else {
            "unattributed"
        },
        pricing_enabled: priced,
        budgets,
        rows,
        totals,
    }))
}

/// One row of `GET /v2/usage`, with its cost as [`Cost`] says.
fn row_view(priced: bool, row: &UsageRow) -> UsageRowView {
    let cost = Cost::of(
        priced,
        row.requests,
        row.cost_usd_micros,
        row.unpriced_requests,
    );
    UsageRowView {
        key: row.key.clone(),
        requests: row.requests,
        failed: row.failed,
        tokens_in: row.tokens_in,
        tokens_out: row.tokens_out,
        cache_read_tokens: row.cache_read_tokens,
        cache_write_tokens: row.cache_write_tokens,
        estimated_requests: row.estimated_requests,
        cost_usd_micros: cost.cost_usd_micros,
        unpriced_requests: row.unpriced_requests,
        partial: cost.partial,
    }
}

/// The rows' totals: what one row does not record, the total does not know
/// either (`null`, never a partial sum shown as the whole).
fn totals_view(priced: bool, rows: &[UsageRow]) -> TotalsView {
    let sum = |field: fn(&UsageRow) -> u64| {
        rows.iter()
            .fold(0u64, |sum, row| sum.saturating_add(field(row)))
    };
    let requests = sum(|row| row.requests);
    let cost_usd_micros = sum(|row| row.cost_usd_micros);
    let unpriced_requests = total(rows.iter().map(|row| row.unpriced_requests));
    let cost = Cost::of(priced, requests, cost_usd_micros, unpriced_requests);
    TotalsView {
        requests,
        failed: total(rows.iter().map(|row| row.failed)),
        tokens_in: sum(|row| row.tokens_in),
        tokens_out: sum(|row| row.tokens_out),
        cost_usd_micros: cost.cost_usd_micros,
        unpriced_requests,
        partial: cost.partial,
    }
}

/// The parameters of a usage question.
struct Asked {
    by: UsageBy,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    session: Option<SessionId>,
}

impl Asked {
    fn parse(query: &str) -> Result<Self, ApiError> {
        let mut asked = Self {
            by: UsageBy::Provider,
            since: None,
            until: None,
            session: None,
        };
        let mut seen = BTreeSet::new();
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value =
                decode(value).ok_or_else(|| bad(&format!("{name} is not encoded right")))?;
            if !seen.insert(name.to_owned()) {
                return Err(bad(&format!("{name} is given twice")));
            }
            match name {
                "by" => {
                    asked.by = match value.as_str() {
                        "provider" => UsageBy::Provider,
                        "model" => UsageBy::Model,
                        "session" => UsageBy::Session,
                        "day" => UsageBy::Day,
                        _ => return Err(bad("by is provider, model, session or day")),
                    };
                }
                "since" | "until" => {
                    let at = DateTime::parse_from_rfc3339(&value)
                        .map_err(|_| bad(&format!("{name} is not an RFC 3339 time")))?
                        .with_timezone(&Utc);
                    if name == "since" {
                        asked.since = Some(at);
                    } else {
                        asked.until = Some(at);
                    }
                }
                "session" => {
                    asked.session = Some(
                        value
                            .parse()
                            .map_err(|_| bad("session is not a session id"))?,
                    );
                }
                _ => return Err(bad(&format!("{name} is not a usage parameter"))),
            }
        }
        Ok(asked)
    }
}

fn bad(message: &str) -> ApiError {
    ApiError {
        status: 400,
        code: "bad_request",
        message: message.to_owned(),
        details: None,
    }
}

/// `%XX` decoding. A literal `+` is kept as it is (it is not a space
/// here), so an RFC 3339 offset may be sent as `+01:00` or `%2B01:00`.
fn decode(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let hex = tail.get(..2)?;
            bytes.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            rest = &tail[2..];
        } else {
            bytes.push(byte);
            rest = tail;
        }
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests;
