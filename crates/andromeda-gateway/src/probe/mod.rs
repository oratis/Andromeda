//! `POST /v2/models/probe` (T05 §4.11.3, T05-12): does a provider answer
//! with the stored key, and does it know a model?
//!
//! The provider's `probe` setting chooses how: `models` lists its models
//! (no tokens), `chat` asks for one output token (a little). Either way the
//! probe is an ordinary request through [`Metering`] under
//! [`TokenLabel::Probe`]: the same upstream path (TLS, address filter,
//! permits), the audit, and for `chat` the budgets and the ledger as an
//! unattributed request. Route admission (G11) is skipped, since `keys
//! add` and T08's `model.route` check probe models no route names yet.
//!
//! The answer is data, HTTP 200 whatever the provider said; only a body
//! that cannot be read (400) or a provider that is not registered (422)
//! is refused. A probe of the same provider and model within 5 seconds
//! gets the cached result. The result is written to the key's
//! `last_probe` only if the key was not replaced meanwhile.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use andromeda_core::{Principal, ProviderId};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{HeaderMap, HeaderValue, header};
use http_body_util::{BodyExt as _, Limited};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::meter::Metering;
use crate::proxy::Admitted;
use crate::proxy::body::prepare;
use crate::proxy::route::parse_target;
use crate::registry::{CompiledModels, Family, ProbeSpec, Provider};
use crate::secrets::api::{ApiError, Reply};
use crate::secrets::{ProbeErrorKind, ProbeErrorRecord, ProbeRecord, SecretStore};
use crate::token::{TokenLabel, TokenMatch};

/// The whole probe, provider and gateway together (T05 §4.11.3).
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
/// A repeated probe within this gets the cached result.
pub const CACHE_FOR: Duration = Duration::from_secs(5);
/// Most model names a result shows (`models_sample`).
pub const SAMPLE: usize = 50;
/// Most bytes of a model list read.
const LIST_BYTES: usize = 4 * 1024 * 1024;
/// Most bytes of an error message kept.
const MESSAGE_BYTES: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeBody {
    provider: String,
    #[serde(default)]
    model: Option<String>,
}

/// What a probe found (T05 §4.11.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeResult {
    pub provider: ProviderId,
    pub ok: bool,
    pub http_status: Option<u16>,
    pub latency_ms: Option<u64>,
    pub checked_at: DateTime<Utc>,
    pub model: Option<String>,
    /// For a `models` probe asked about a model: whether the list has it.
    pub model_listed: Option<bool>,
    /// At most [`SAMPLE`] names from the list; operator and host only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub models_sample: Option<Vec<String>>,
    pub error: Option<ProbeErrorRecord>,
}

impl ProbeResult {
    /// What T08's `model.route` check accepts: `ok`, and a model list that
    /// does not leave the model out.
    #[must_use]
    pub fn route_ok(&self) -> bool {
        self.ok && self.model_listed != Some(false)
    }
}

/// Results by provider and model, with when they were found.
type Cache = HashMap<(ProviderId, Option<String>), (Instant, ProbeResult)>;

/// Probes providers through [`Metering`].
pub struct Prober {
    metering: Arc<Metering>,
    secrets: Arc<SecretStore>,
    cache: Mutex<Cache>,
    timeout: Duration,
}

impl Prober {
    #[must_use]
    pub fn new(metering: Arc<Metering>, secrets: Arc<SecretStore>) -> Self {
        Self {
            metering,
            secrets,
            cache: Mutex::default(),
            timeout: PROBE_TIMEOUT,
        }
    }

    /// Another time limit than [`PROBE_TIMEOUT`] (tests).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// `POST /v2/models/probe` for `caller` (harness, operator or host;
    /// `andromedad` checks the role).
    ///
    /// # Errors
    /// 400 `bad_request` for a body that is not `{"provider", "model"?}`;
    /// 422 `provider_unknown` for a provider that is not registered.
    pub async fn handle(
        &self,
        models: &Arc<CompiledModels>,
        body: &[u8],
        caller: Principal,
        now: DateTime<Utc>,
    ) -> Result<Reply<ProbeResult>, ApiError> {
        let request: ProbeBody = serde_json::from_slice(body).map_err(|error| ApiError {
            status: 400,
            code: "bad_request",
            message: format!("the body is not a probe request: {error}"),
            details: None,
        })?;
        let provider =
            ProviderId::new(&request.provider).map_err(|_| unknown(&request.provider))?;
        let mut result = self
            .probe(models, &provider, request.model.as_deref(), now)
            .await?;
        if !matches!(caller, Principal::Operator | Principal::Host) {
            result.models_sample = None;
        }
        Ok(Reply {
            status: 200,
            body: result,
        })
    }

    /// The probe itself, for the endpoint, `keys add` and T08's
    /// `model.route` check ([`ProbeResult::route_ok`]).
    ///
    /// # Errors
    /// 422 `provider_unknown` for a provider that is not registered.
    pub async fn probe(
        &self,
        models: &Arc<CompiledModels>,
        id: &ProviderId,
        model: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<ProbeResult, ApiError> {
        let provider = models
            .providers()
            .get(id)
            .ok_or_else(|| unknown(id.as_str()))?
            .clone();
        let key = (provider.id.clone(), model.map(str::to_owned));
        if let Some((at, cached)) = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            && at.elapsed() < CACHE_FOR
        {
            return Ok(cached.clone());
        }
        let result = self.run(models, &provider, model, now).await;
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, (Instant::now(), result.clone()));
        Ok(result)
    }

    async fn run(
        &self,
        models: &Arc<CompiledModels>,
        provider: &Provider,
        model: Option<&str>,
        now: DateTime<Utc>,
    ) -> ProbeResult {
        let mut result = ProbeResult {
            provider: provider.id.clone(),
            ok: false,
            http_status: None,
            latency_ms: None,
            checked_at: now,
            model: model.map(str::to_owned),
            model_listed: None,
            models_sample: None,
            error: None,
        };
        if !provider.enabled {
            result.error = Some(failure(
                ProbeErrorKind::Disabled,
                "the provider is disabled",
            ));
            return result;
        }
        // The key's metadata as the probe starts: the result is written
        // only if the key is still this one when it ends.
        let key = match &provider.secret {
            Some(name) => {
                let Some(meta) = self.secrets.meta(name) else {
                    result.error = Some(failure(
                        ProbeErrorKind::SecretMissing,
                        &format!("no API key is stored for {}", provider.id),
                    ));
                    return result;
                };
                Some((name.clone(), meta.updated_at))
            }
            None => None,
        };
        let listing = matches!(provider.probe, ProbeSpec::Models {});
        match self.exchange(models, provider, model).await {
            Err(error) => result.error = Some(error),
            Ok(answer) => {
                result.http_status = Some(answer.status);
                result.latency_ms = Some(answer.latency_ms);
                if let Some(error) = answer.error {
                    result.error = Some(error);
                } else {
                    result.ok = true;
                    if listing {
                        let names = listed(provider.family, &answer.body);
                        result.model_listed =
                            model.map(|model| names.iter().any(|name| name == model));
                        result.models_sample = Some(names.into_iter().take(SAMPLE).collect());
                    }
                }
            }
        }
        if let Some((name, updated_at)) = key {
            let record = ProbeRecord {
                at: now,
                provider: provider.id.clone(),
                ok: result.ok,
                http_status: result.http_status,
                latency_ms: result.latency_ms,
                error: result.error.clone(),
            };
            // A key replaced meanwhile drops the result (`false`); a
            // metadata write that fails leaves the old `last_probe`, and the
            // caller still gets this result.
            let _ = self.secrets.record_probe(&name, record, updated_at);
        }
        result
    }

    /// The probe's request through `Metering`, within the time limit.
    async fn exchange(
        &self,
        models: &Arc<CompiledModels>,
        provider: &Provider,
        model: Option<&str>,
    ) -> Result<Answer, ProbeErrorRecord> {
        let admitted = admitted(models, provider, model)?;
        let started = Instant::now();
        let exchanged = tokio::time::timeout(self.timeout, async {
            let response = self.metering.probe(admitted).await;
            let status = response.status().as_u16();
            let code = response
                .headers()
                .get("x-andromeda-error")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let body = Limited::new(response.into_body(), LIST_BYTES)
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            (status, code, body)
        })
        .await;
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let Ok((status, code, body)) = exchanged else {
            return Err(failure(
                ProbeErrorKind::Timeout,
                &format!("no answer within {} s", self.timeout.as_secs()),
            ));
        };
        let error = classify(status, code.as_deref(), &body);
        Ok(Answer {
            status,
            latency_ms,
            body,
            error,
        })
    }
}

/// What came back.
struct Answer {
    status: u16,
    latency_ms: u64,
    body: Bytes,
    error: Option<ProbeErrorRecord>,
}

fn unknown(provider: &str) -> ApiError {
    ApiError {
        status: 422,
        code: "provider_unknown",
        message: format!("provider {provider:?} is not registered"),
        details: None,
    }
}

fn failure(kind: ProbeErrorKind, message: &str) -> ProbeErrorRecord {
    let mut message = message.to_owned();
    if message.len() > MESSAGE_BYTES {
        let mut end = MESSAGE_BYTES;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
    }
    ProbeErrorRecord { kind, message }
}

/// The failure an answer means, if any: the gateway's own code first,
/// then the provider's status (T05 §4.11.3's kinds).
fn classify(status: u16, code: Option<&str>, body: &[u8]) -> Option<ProbeErrorRecord> {
    let by_status = |status: u16| match status {
        401 | 403 => ProbeErrorKind::AuthFailed,
        404 => ProbeErrorKind::NotFound,
        429 => ProbeErrorKind::RateLimited,
        _ => ProbeErrorKind::UpstreamError,
    };
    let kind = match code {
        None if (200..300).contains(&status) => return None,
        None | Some("upstream_error") => by_status(status),
        Some("secret_missing") => ProbeErrorKind::SecretMissing,
        Some("provider_unknown") => ProbeErrorKind::Disabled,
        Some("upstream_auth_failed") => ProbeErrorKind::AuthFailed,
        Some("upstream_unavailable") => ProbeErrorKind::Network,
        Some("upstream_timeout") => ProbeErrorKind::Timeout,
        Some("budget_exhausted" | "gateway_busy") => ProbeErrorKind::RateLimited,
        Some(_) => ProbeErrorKind::UpstreamError,
    };
    Some(failure(kind, &message_of(status, code, body)))
}

/// A short description: the gateway's message, or the provider's status.
fn message_of(status: u16, code: Option<&str>, body: &[u8]) -> String {
    let value: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let message = value["error"]["message"]
        .as_str()
        .or_else(|| value["message"].as_str());
    match (code, message) {
        (Some(_), Some(message)) => message.to_owned(),
        _ => format!("the provider answered HTTP {status}"),
    }
}

/// The model names of a model list (`data[].id`; Gemini's
/// `models[].name` without `models/`).
fn listed(family: Family, body: &[u8]) -> Vec<String> {
    let value: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let (items, field) = match family {
        Family::Gemini => (&value["models"], "name"),
        Family::Anthropic | Family::Openai => (&value["data"], "id"),
    };
    items
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item[field].as_str())
                .map(|name| name.strip_prefix("models/").unwrap_or(name).to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// The probe as an admitted request: a model list, or one output token.
fn admitted(
    models: &Arc<CompiledModels>,
    provider: &Provider,
    model: Option<&str>,
) -> Result<Admitted, ProbeErrorRecord> {
    let base = provider.gateway_path();
    let (method, path, body) = match &provider.probe {
        ProbeSpec::Models {} => {
            let list = match provider.family {
                Family::Anthropic => "/v1/models",
                Family::Openai => "/models",
                Family::Gemini => "/v1beta/models",
            };
            ("GET", format!("{base}{list}"), Vec::new())
        }
        ProbeSpec::Chat { model: default } => {
            let model = model.unwrap_or(default);
            let (path, body) = match provider.family {
                Family::Anthropic => (
                    "/v1/messages".to_owned(),
                    json!({"model": model, "max_tokens": 1,
                           "messages": [{"role": "user", "content": "ping"}]}),
                ),
                Family::Openai => (
                    "/chat/completions".to_owned(),
                    json!({"model": model, "max_tokens": 1,
                           "messages": [{"role": "user", "content": "ping"}]}),
                ),
                Family::Gemini => (
                    format!("/v1beta/models/{model}:generateContent"),
                    json!({"contents": [{"role": "user", "parts": [{"text": "ping"}]}],
                           "generationConfig": {"maxOutputTokens": 1}}),
                ),
            };
            (
                "POST",
                format!("{base}{path}"),
                body.to_string().into_bytes(),
            )
        }
    };
    let providers = models.providers();
    let target = parse_target(method, &path, providers)
        .map_err(|refusal| failure(ProbeErrorKind::NotFound, &refusal.message))?;
    let prepared = prepare(&target, body, providers)
        .map_err(|refusal| failure(ProbeErrorKind::NotFound, &refusal.message))?;
    let mut headers = HeaderMap::new();
    if method == "POST" {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    if provider.family == Family::Anthropic {
        headers.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
    }
    let quota = Arc::new(Semaphore::new(1))
        .try_acquire_owned()
        .map_err(|_| failure(ProbeErrorKind::UpstreamError, "no memory quota"))?;
    Ok(Admitted {
        target,
        provider: provider.clone(),
        models: Arc::clone(models),
        prepared,
        token: TokenMatch {
            id: Uuid::nil(),
            label: TokenLabel::Probe,
            uid: None,
            budget: None,
        },
        headers,
        remote: SocketAddr::from(([127, 0, 0, 1], 0)),
        quota,
    })
}

#[cfg(test)]
mod tests;
