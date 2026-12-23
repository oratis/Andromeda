//! `POST /v2/models/probe` (T05 §4.11.3, T05-12): does a provider answer
//! with the stored key, and does it know a model?
//!
//! The provider's `probe` setting chooses how: `models` lists its models
//! (no tokens), `chat` asks for one output token (a little). Either way the
//! probe is an ordinary request through [`Metering`] under
//! [`TokenLabel::Probe`]: the same upstream path (TLS, address filter,
//! permits), the audit under the caller's principal, and for `chat` the
//! budgets and the ledger as an unattributed request. Route admission
//! (G11) is skipped for the operator, the host and the kernel, since
//! `keys add` and T08's `model.route` check probe models no route names
//! yet; the harness's probes are admitted like its requests. A `models`
//! probe's list request names no model of its own, so for a caller that
//! is admitted as a route it carries the probed model, and G11 judges it
//! as it judges a chat probe's (refused before anything is sent, audited
//! as the caller's): without that, any model name would have been
//! reported `model_listed` to the harness, routed or not.
//!
//! The answer is data, HTTP 200 whatever the provider said; only a body
//! that cannot be read (400) or a provider that is not registered (422)
//! is refused. A model list that is cut (another page, too long, broken
//! off) says nothing about a model: `model_listed` is then `null`. The
//! same probe within 5 seconds, with the same key, gets the cached result;
//! a `models` probe's list is cached once for every model. The cache
//! holds at most [`CACHE_ENTRIES`]. The result is written to the key's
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
/// Most cached probes.
pub const CACHE_ENTRIES: usize = 64;
/// Longest model name a probe takes.
const MODEL_BYTES: usize = 256;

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

/// What a cached probe is for: the compiled registry it ran against (by
/// identity: a reloaded generation is a new one), the provider, the model
/// (`None` for a `models` probe, whose list serves every model), the
/// stored key's `updated_at` (a new key is a new probe, #210 review) and
/// whether route admission applied (the harness's probes are admitted,
/// the others not).
type CacheKey = (
    usize,
    ProviderId,
    Option<String>,
    Option<DateTime<Utc>>,
    bool,
);

/// A cached probe: when, its result, and for a `models` probe the whole
/// list (`None` when it was cut).
struct Cached {
    at: Instant,
    result: ProbeResult,
    names: Option<Vec<String>>,
    /// Held so the registry's address (part of the key) cannot be reused
    /// by a later generation while this entry lives (#210 re-review).
    _models: Arc<CompiledModels>,
}

type Cache = HashMap<CacheKey, Cached>;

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
        if request
            .model
            .as_ref()
            .is_some_and(|model| model.len() > MODEL_BYTES)
        {
            return Err(ApiError {
                status: 400,
                code: "bad_request",
                message: format!("a model name has at most {MODEL_BYTES} bytes"),
                details: Some(json!({"field": "model"})),
            });
        }
        let provider =
            ProviderId::new(&request.provider).map_err(|_| unknown(&request.provider))?;
        let mut result = self
            .probe(models, &provider, request.model.as_deref(), caller, now)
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
    /// `model.route` check ([`ProbeResult::route_ok`]). `caller` is the
    /// principal it is audited under; an in-process caller (T08) is
    /// [`Principal::Kernel`].
    ///
    /// # Errors
    /// 422 `provider_unknown` for a provider that is not registered.
    pub async fn probe(
        &self,
        models: &Arc<CompiledModels>,
        id: &ProviderId,
        model: Option<&str>,
        caller: Principal,
        now: DateTime<Utc>,
    ) -> Result<ProbeResult, ApiError> {
        let provider = models
            .providers()
            .get(id)
            .ok_or_else(|| unknown(id.as_str()))?
            .clone();
        let listing = matches!(provider.probe, ProbeSpec::Models {});
        let key_at = provider
            .secret
            .as_ref()
            .and_then(|name| self.secrets.meta(name))
            .map(|meta| meta.updated_at);
        let routed = crate::meter::probe_admits_as_route(caller);
        let key: CacheKey = (
            Arc::as_ptr(models) as usize,
            provider.id.clone(),
            // One list for every model, but only for a caller that is not
            // admitted as a route: the harness's list probe is admitted
            // per model, so a list fetched for one model is never another's.
            if listing && !routed {
                None
            } else {
                model.map(str::to_owned)
            },
            key_at,
            routed,
        );
        if let Some(cached) = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .filter(|cached| cached.at.elapsed() < CACHE_FOR)
        {
            let mut result = cached.result.clone();
            if listing {
                result.model = model.map(str::to_owned);
                result.model_listed = listed_in(cached.names.as_deref(), model);
            }
            return Ok(result);
        }
        let (result, names) = self.run(models, &provider, model, caller, now).await;
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        cache.retain(|_, cached| cached.at.elapsed() < CACHE_FOR);
        if cache.len() >= CACHE_ENTRIES
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, cached)| cached.at)
                .map(|(key, _)| key.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(
            key,
            Cached {
                at: Instant::now(),
                result: result.clone(),
                names,
                _models: Arc::clone(models),
            },
        );
        Ok(result)
    }

    /// The probe, and for a `models` probe the whole list (`None` when cut).
    async fn run(
        &self,
        models: &Arc<CompiledModels>,
        provider: &Provider,
        model: Option<&str>,
        caller: Principal,
        now: DateTime<Utc>,
    ) -> (ProbeResult, Option<Vec<String>>) {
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
            return (result, None);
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
                    return (result, None);
                };
                Some((name.clone(), meta.updated_at))
            }
            None => None,
        };
        let listing = matches!(provider.probe, ProbeSpec::Models {});
        let mut names = None;
        // Whether the provider was asked: a request the gateway refused
        // itself (or never built) says nothing about the key, so it does not
        // become the key's `last_probe` (#210 re-review).
        let asked = match self.exchange(models, provider, model, caller).await {
            Err((error, sent)) => {
                result.error = Some(error);
                sent
            }
            Ok(answer) => {
                result.http_status = Some(answer.status);
                result.latency_ms = Some(answer.latency_ms);
                if let Some(error) = answer.error {
                    result.error = Some(error);
                } else {
                    result.ok = true;
                    if listing {
                        // A list that is cut says nothing about a model.
                        names = answer
                            .body
                            .as_deref()
                            .and_then(|body| listed(provider.family, body));
                        result.model_listed = listed_in(names.as_deref(), model);
                        result.models_sample = names
                            .as_ref()
                            .map(|names| names.iter().take(SAMPLE).cloned().collect());
                    }
                }
                !answer.refused
            }
        };
        if let Some((name, updated_at)) = key.filter(|_| asked) {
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
            // caller still gets this result. It waits for the store's other
            // writer and syncs a file: on the blocking pool.
            let secrets = Arc::clone(&self.secrets);
            let _ = tokio::task::spawn_blocking(move || {
                secrets.record_probe(&name, record, updated_at)
            })
            .await;
        }
        (result, names)
    }

    /// The probe's request through `Metering`, within the time limit. A
    /// failure says whether the request was sent (a timeout) or not (it
    /// could not be built).
    async fn exchange(
        &self,
        models: &Arc<CompiledModels>,
        provider: &Provider,
        model: Option<&str>,
        caller: Principal,
    ) -> Result<Answer, (ProbeErrorRecord, bool)> {
        let routed = crate::meter::probe_admits_as_route(caller);
        let admitted = admitted(models, provider, model, routed).map_err(|error| (error, false))?;
        let started = Instant::now();
        let exchanged = tokio::time::timeout(self.timeout, async {
            let response = self.metering.probe(admitted, caller).await;
            let status = response.status().as_u16();
            let code = response
                .headers()
                .get("x-andromeda-error")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            // `None` when the body could not be read whole (too long, or
            // broken off).
            let body = Limited::new(response.into_body(), LIST_BYTES)
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .ok();
            (status, code, body)
        })
        .await;
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let Ok((status, code, body)) = exchanged else {
            return Err((
                failure(
                    ProbeErrorKind::Timeout,
                    &format!("no answer within {} s", self.timeout.as_secs()),
                ),
                true,
            ));
        };
        let error = classify(status, code.as_deref(), body.as_deref().unwrap_or_default());
        Ok(Answer {
            status,
            latency_ms,
            body,
            error,
            // The gateway's own refusals carry a code that is not one of
            // the `upstream_*` ones (T05 §4.6.5).
            refused: code.is_some_and(|code| !code.starts_with("upstream_")),
        })
    }
}

/// What came back; `body` is `None` when it could not be read whole.
struct Answer {
    status: u16,
    latency_ms: u64,
    body: Option<Bytes>,
    error: Option<ProbeErrorRecord>,
    /// The gateway refused the request itself; the provider was not asked.
    refused: bool,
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

/// The model names of a whole model list (`data[].id`; Gemini's
/// `models[].name` without `models/`), or `None` when the list is not
/// whole: another page follows (`has_more` in the Anthropic and `OpenAI` families,
/// Gemini's `nextPageToken`), or it is not a list at all.
fn listed(family: Family, body: &[u8]) -> Option<Vec<String>> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let (items, field, more) = match family {
        Family::Gemini => (
            &value["models"],
            "name",
            value["nextPageToken"]
                .as_str()
                .is_some_and(|token| !token.is_empty()),
        ),
        Family::Anthropic | Family::Openai => (&value["data"], "id", value["has_more"] == true),
    };
    if more {
        return None;
    }
    let names = items
        .as_array()?
        .iter()
        .filter_map(|item| item[field].as_str())
        .map(|name| name.strip_prefix("models/").unwrap_or(name).to_owned())
        .collect();
    Some(names)
}

/// Whether a whole list has `model`; `None` without a model or a whole
/// list.
fn listed_in(names: Option<&[String]>, model: Option<&str>) -> Option<bool> {
    let model = model?;
    Some(names?.iter().any(|name| name == model))
}

/// The probe as an admitted request: a model list, or one output token.
/// `routed`: the caller is admitted as a route, so a list request carries
/// the probed model for G11 to judge (it names none of its own).
fn admitted(
    models: &Arc<CompiledModels>,
    provider: &Provider,
    model: Option<&str>,
    routed: bool,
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
    let mut prepared = prepare(&target, body, providers)
        .map_err(|refusal| failure(ProbeErrorKind::NotFound, &refusal.message))?;
    if routed && matches!(provider.probe, ProbeSpec::Models {}) {
        prepared.model = model.map(str::to_owned);
    }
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
