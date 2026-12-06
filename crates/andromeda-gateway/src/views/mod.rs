//! The read-only model endpoints (T05 §4.11.1, §4.11.2, §4.11.4; T05-13):
//! `GET /v2/models/providers`, `GET /v2/models/routes` and `GET
//! /v2/usage`, as the JSON `andromedad` answers them with. None of them
//! carries a key or a token: providers name their secret and whether it is
//! stored; `lisa_env` lists model names only.

use std::collections::BTreeSet;

use andromeda_core::{Principal, SessionId};
use chrono::{DateTime, Duration, DurationRound as _, SecondsFormat, Utc};
use serde_json::{Value, json};

use crate::meter::{Metering, UsageBy, UsageQuery, UsageRow};
use crate::registry::{CompiledModels, Finding, LisaModelEnv, ModelPattern};
use crate::secrets::SecretStore;
use crate::secrets::api::ApiError;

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
    let providers: Vec<Value> = models
        .providers()
        .iter()
        .map(|provider| {
            let meta = provider.secret.as_ref().and_then(|name| secrets.meta(name));
            let last_probe = meta.as_ref().and_then(|meta| meta.last_probe.as_ref()).map(|probe| {
                json!({
                    "at": time(probe.at),
                    "ok": probe.ok,
                    "http_status": probe.http_status,
                    "latency_ms": probe.latency_ms,
                    "error": probe.error,
                })
            });
            json!({
                "id": provider.id,
                "display_name": provider.display_name,
                "family": provider.family.as_str(),
                "source": provider.source,
                "overridden": provider.overridden,
                "enabled": provider.enabled,
                "gateway_path": provider.gateway_path(),
                "base_url": provider.base_url.to_string(),
                "network": provider.network,
                "secret": provider.secret,
                "secret_present": meta.is_some(),
                "models": provider.models.iter().map(ModelPattern::as_str).collect::<Vec<_>>(),
                "suggested": {"strong": provider.suggested.strong, "small": provider.suggested.small},
                "last_probe": last_probe,
            })
        })
        .collect();
    json!({
        "generation": generation,
        "pricing_enabled": models.providers().pricing().enabled,
        "providers": providers,
        "degraded": degraded,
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
    let routes: Vec<Value> = compiled
        .routes
        .iter()
        .map(|route| {
            json!({
                "purpose": route.purpose,
                "provider": route.provider,
                "model": route.model,
                "lisa_model": route.lisa_model,
                "tier": route.tier,
                "inherited": route.inherited,
            })
        })
        .collect();
    let fallback: Vec<Value> = compiled
        .fallback
        .iter()
        .map(|target| json!({"provider": target.provider, "model": target.model}))
        .collect();
    let allow: Vec<Value> = compiled
        .allow
        .iter()
        .map(|entry| {
            json!({
                "provider": entry.provider,
                "models": entry.models.iter().map(ModelPattern::as_str).collect::<Vec<_>>(),
            })
        })
        .collect();
    let grants = models.model_routes();
    let mut warnings: Vec<Value> = findings
        .iter()
        .filter(|finding| finding.code != "secret_missing")
        .map(|finding| json!({"code": finding.code, "message": finding.message}))
        .collect();
    for (provider, _) in &grants {
        let missing = models
            .providers()
            .get(provider)
            .and_then(|provider| provider.secret.as_ref())
            .is_some_and(|name| secrets.meta(name).is_none());
        if missing {
            warnings.push(json!({
                "code": "secret_missing",
                "message": format!(
                    "provider {provider} has no key; run \"andromeda keys add {provider}\""
                ),
            }));
        }
    }
    json!({
        "generation": generation,
        "routes": routes,
        "fallback": fallback,
        "allow": allow,
        "model_grants": grants
            .iter()
            .map(|(provider, models)| json!({"provider": provider, "models": models}))
            .collect::<Vec<_>>(),
        "lisa_env": env.model_vars(),
        "lisa_env_digest": env.digest(),
        "warnings": warnings,
    })
}

fn time(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// `GET /v2/usage` (§4.11.4) for `caller`, from the raw query string:
/// `by=provider|model|session|day` (default `provider`), `since` and
/// `until` (RFC 3339, widened to whole hours; default today so far) and
/// `session`.
///
/// # Errors
/// 400 `bad_request` for an unknown, repeated or unreadable parameter or
/// an empty window; 403 `forbidden` for a viewer's or the harness's
/// session question (the gateway knows no sessions before T05-16); 503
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
    if sessions && matches!(caller, Principal::Viewer | Principal::Harness) {
        return Err(ApiError {
            status: 403,
            code: "forbidden",
            message: "usage by session is for the operator and the host".to_owned(),
            details: None,
        });
    }
    let hour = Duration::hours(1);
    let since = asked
        .since
        .unwrap_or_else(|| now.duration_trunc(Duration::days(1)).unwrap_or(now));
    let since = since.duration_trunc(hour).unwrap_or(since);
    let until = asked.until.unwrap_or(now);
    let floor = until.duration_trunc(hour).unwrap_or(until);
    let until = if floor == until { until } else { floor + hour };
    if since >= until {
        return Err(bad("the window is empty: since must come before until"));
    }
    let rows = metering
        .ledger()
        .query(&UsageQuery {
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
    let priced = models.providers().pricing().enabled;
    let cost = |cost: u64| priced.then_some(cost);
    let mut totals = UsageRow::default();
    let rows: Vec<Value> = rows
        .iter()
        .map(|row| {
            totals.requests = totals.requests.saturating_add(row.requests);
            totals.failed = totals.failed.saturating_add(row.failed);
            totals.tokens_in = totals.tokens_in.saturating_add(row.tokens_in);
            totals.tokens_out = totals.tokens_out.saturating_add(row.tokens_out);
            totals.cost_usd_micros = totals.cost_usd_micros.saturating_add(row.cost_usd_micros);
            json!({
                "key": row.key,
                "requests": row.requests,
                "failed": row.failed,
                "tokens_in": row.tokens_in,
                "tokens_out": row.tokens_out,
                "cache_read_tokens": row.cache_read_tokens,
                "cache_write_tokens": row.cache_write_tokens,
                "estimated_requests": row.estimated_requests,
                "cost_usd_micros": cost(row.cost_usd_micros),
            })
        })
        .collect();
    Ok(json!({
        "generated_at": time(now),
        "window": {"since": time(since), "until": time(until)},
        "by": asked.by,
        "attribution": "unattributed",
        "pricing_enabled": priced,
        "budgets": metering.budget_report(now),
        "rows": rows,
        "totals": {
            "requests": totals.requests,
            "failed": totals.failed,
            "tokens_in": totals.tokens_in,
            "tokens_out": totals.tokens_out,
            "cost_usd_micros": cost(totals.cost_usd_micros),
        },
    }))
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

/// `%XX` decoding (a `+` in an RFC 3339 offset arrives as `%2B`).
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
