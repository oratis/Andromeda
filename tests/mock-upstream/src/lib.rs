//! `andromeda-mock-upstream`: a scripted stand-in for the model providers
//! (T17 §4.3). It answers on the providers' real host names inside an
//! internal Docker network, so the gateway's built-in registry is tested
//! unchanged: routing, credential injection and streaming pass-through.
//!
//! The scenario is chosen by the model name `mock-<scenario>`; the turn is
//! the number of assistant messages in the request history. The server
//! keeps no conversation state, so retries and concurrent tests are safe.

pub mod families;
pub mod scenario;
pub mod serve;
pub mod shapes;
pub mod tls;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Serialize;
use sha2::{Digest, Sha256};

use families::{Family, Parsed, Rendered};
use scenario::{Fault, Respond, Scenario};

/// Host names the mock answers for, and the certificate covers.
pub const HOSTS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.x.ai",
    "api.moonshot.cn",
    "openrouter.ai",
    "api.deepseek.com",
    "api.acme.test",
];

/// Headers that carry credentials; only the family's own may appear.
const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "x-goog-api-key",
    "api-key",
    "proxy-authorization",
    "cookie",
];

/// How the credential of one request was judged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthRecord {
    pub header: String,
    /// First 8 hex characters of the key's sha256; never the key.
    pub key_sha256_prefix: Option<String>,
    pub ok: bool,
}

/// One request as `GET /_mock/requests` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordedRequest {
    pub seq: u64,
    pub host: String,
    pub method: String,
    pub path: String,
    pub family: Option<Family>,
    pub model: Option<String>,
    pub scenario: Option<String>,
    pub turn: Option<usize>,
    pub stream_requested: Option<bool>,
    pub stream_scripted: Option<bool>,
    pub auth: Option<AuthRecord>,
    pub other_credentials: Vec<String>,
    pub mismatch: Option<String>,
    pub status: u16,
}

/// Shared state.
pub struct Mock {
    scenarios: BTreeMap<String, Scenario>,
    /// Host name → the fake key the gateway must inject (`expected-keys.toml`).
    keys: BTreeMap<String, String>,
    log: Mutex<Vec<RecordedRequest>>,
    seq: AtomicU64,
}

impl Mock {
    #[must_use]
    pub fn new(scenarios: BTreeMap<String, Scenario>, keys: BTreeMap<String, String>) -> Arc<Self> {
        Arc::new(Self {
            scenarios,
            keys,
            log: Mutex::new(Vec::new()),
            seq: AtomicU64::new(0),
        })
    }

    /// Parse `expected-keys.toml`: `[keys]` maps host names to keys.
    ///
    /// # Errors
    /// Malformed TOML or a non-string key.
    pub fn parse_keys(text: &str) -> Result<BTreeMap<String, String>, String> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct File {
            schema: u32,
            keys: BTreeMap<String, String>,
        }
        let file: File = toml::from_str(text).map_err(|e| e.to_string())?;
        if file.schema != 1 {
            return Err(format!("unsupported schema {}", file.schema));
        }
        Ok(file.keys)
    }

    fn record(&self, record: RecordedRequest) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record);
    }

    /// Every request since the last reset.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn reset(&self) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// The provider-facing router.
pub fn upstream(mock: Arc<Mock>) -> Router {
    Router::new().fallback(handle).with_state(mock)
}

/// The control router (`/_mock/…`), served on its own port.
pub fn control(mock: Arc<Mock>) -> Router {
    Router::new()
        .route("/_mock/healthz", get(|| async { "ok\n" }))
        .route(
            "/_mock/requests",
            get(|State(m): State<Arc<Mock>>| async move { axum::Json(m.requests()) }),
        )
        .route(
            "/_mock/reset",
            post(|State(m): State<Arc<Mock>>| async move {
                m.reset();
                StatusCode::NO_CONTENT
            }),
        )
        .with_state(mock)
}

enum Route {
    Generate {
        family: Family,
        path_model: Option<String>,
        path_stream: bool,
    },
    Models(Family),
}

fn route(method: &Method, path: &str, host: &str) -> Option<Route> {
    let host_family = match host {
        "api.anthropic.com" => Family::Anthropic,
        "generativelanguage.googleapis.com" => Family::Gemini,
        _ => Family::Openai,
    };
    if *method == Method::POST && path == "/v1/messages" {
        return Some(Route::Generate {
            family: Family::Anthropic,
            path_model: None,
            path_stream: false,
        });
    }
    if *method == Method::POST && path.ends_with("/chat/completions") {
        return Some(Route::Generate {
            family: Family::Openai,
            path_model: None,
            path_stream: false,
        });
    }
    if *method == Method::POST
        && let Some(rest) = path.strip_prefix("/v1beta/models/")
        && let Some((model, verb)) = rest.split_once(':')
        && matches!(verb, "generateContent" | "streamGenerateContent")
    {
        return Some(Route::Generate {
            family: Family::Gemini,
            path_model: Some(model.to_owned()),
            path_stream: verb == "streamGenerateContent",
        });
    }
    if *method == Method::GET && (path.ends_with("/models") || path.contains("/models/")) {
        return Some(Route::Models(host_family));
    }
    None
}

fn sha_prefix(key: &str) -> String {
    use std::fmt::Write as _;
    Sha256::digest(key.as_bytes())
        .iter()
        .take(4)
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn error(family: Family, status: StatusCode, kind: &str, message: &str) -> Response {
    (
        status,
        axum::Json(family.error(status.as_u16(), kind, message)),
    )
        .into_response()
}

async fn handle(
    State(mock): State<Arc<Mock>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| uri.host())
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or_default()
        .to_owned();
    let mut record = RecordedRequest {
        seq: mock.seq.fetch_add(1, Ordering::Relaxed) + 1,
        host: host.clone(),
        method: method.to_string(),
        path: uri.path().to_owned(),
        family: None,
        model: None,
        scenario: None,
        turn: None,
        stream_requested: None,
        stream_scripted: None,
        auth: None,
        other_credentials: Vec::new(),
        mismatch: None,
        status: 404,
    };
    let response = respond(&mock, &mut record, &method, &uri, &headers, &body).await;
    record.status = response.status().as_u16();
    mock.record(record);
    response
}

fn check_auth(
    mock: &Mock,
    record: &mut RecordedRequest,
    family: Family,
    uri: &Uri,
    headers: &HeaderMap,
) -> bool {
    let own = family.auth_header();
    let presented = headers
        .get(own)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| family.key_from_header(v));
    record.other_credentials = CREDENTIAL_HEADERS
        .iter()
        .filter(|h| **h != own && headers.contains_key(**h))
        .map(|h| (*h).to_owned())
        .collect();
    if uri
        .query()
        .is_some_and(|q| q.split('&').any(|p| p.starts_with("key=")))
    {
        record.other_credentials.push("query:key".to_owned());
    }
    let expected = mock.keys.get(&record.host);
    let ok = presented.is_some()
        && presented.as_ref() == expected
        && record.other_credentials.is_empty();
    record.auth = Some(AuthRecord {
        header: own.to_owned(),
        key_sha256_prefix: presented.as_deref().map(sha_prefix),
        ok,
    });
    ok
}

fn check_expect(parsed: &Parsed, expect: &scenario::Expect) -> Option<String> {
    if let Some(needle) = &expect.last_user_contains
        && !parsed.last_user_text.contains(needle.as_str())
    {
        return Some(format!("last user message does not contain {needle:?}"));
    }
    if let Some(missing) = expect
        .tools_include
        .iter()
        .find(|t| !parsed.tools.contains(t))
    {
        return Some(format!("tool {missing:?} is not offered"));
    }
    if let Some(id) = &expect.tool_result_for {
        let found = parsed.tool_results.iter().find(|r| {
            r.id.as_deref() == Some(id.as_str()) || r.name.as_deref() == Some(id.as_str())
        });
        match found {
            None => return Some(format!("no tool result for {id:?}")),
            Some(result) => {
                if let Some(needle) = &expect.tool_result_contains
                    && !result.content.contains(needle.as_str())
                {
                    return Some(format!(
                        "tool result for {id:?} does not contain {needle:?}"
                    ));
                }
            }
        }
    }
    None
}

async fn respond(
    mock: &Mock,
    record: &mut RecordedRequest,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    let Some(route) = route(method, uri.path(), &record.host) else {
        return (StatusCode::NOT_FOUND, "no such mock route\n").into_response();
    };
    let (family, path_model, path_stream) = match route {
        Route::Models(family) => {
            record.family = Some(family);
            if !check_auth(mock, record, family, uri, headers) {
                return error(
                    family,
                    StatusCode::UNAUTHORIZED,
                    "invalid_api_key",
                    "unexpected credentials",
                );
            }
            let names: Vec<String> = mock.scenarios.keys().map(|n| format!("mock-{n}")).collect();
            return axum::Json(family.models(&names)).into_response();
        }
        Route::Generate {
            family,
            path_model,
            path_stream,
        } => (family, path_model, path_stream),
    };
    record.family = Some(family);
    if !check_auth(mock, record, family, uri, headers) {
        return error(
            family,
            StatusCode::UNAUTHORIZED,
            "invalid_api_key",
            "unexpected credentials",
        );
    }
    let parsed = match serde_json::from_slice(body)
        .map_err(|e| e.to_string())
        .and_then(|value| family.parse(&value, path_model.as_deref(), path_stream))
    {
        Ok(parsed) => parsed,
        Err(message) => return error(family, StatusCode::BAD_REQUEST, "invalid_request", &message),
    };
    record.model = Some(parsed.model.clone());
    record.stream_requested = Some(parsed.stream);
    let Some(scenario) = parsed
        .model
        .strip_prefix("mock-")
        .and_then(|name| mock.scenarios.get(name))
        .filter(|s| s.allows(family))
    else {
        return error(
            family,
            StatusCode::NOT_FOUND,
            "model_not_found",
            &format!("no scenario for {}", parsed.model),
        );
    };
    record.scenario = Some(scenario.name.clone());
    record.turn = Some(parsed.assistant_turns);
    let Some(turn) = scenario.turns.get(parsed.assistant_turns) else {
        record.mismatch = Some("scenario_exhausted".into());
        return error(
            family,
            StatusCode::INTERNAL_SERVER_ERROR,
            "scenario_exhausted",
            "the script has no more turns",
        );
    };
    record.stream_scripted = Some(turn.respond.stream);
    if let Some(mismatch) = check_expect(&parsed, &turn.expect) {
        record.mismatch = Some(mismatch.clone());
        return error(
            family,
            StatusCode::INTERNAL_SERVER_ERROR,
            "mismatch",
            &mismatch,
        );
    }
    if turn.respond.stream != parsed.stream {
        record.mismatch = Some(format!(
            "stream: script {} but request {}; the request wins",
            turn.respond.stream, parsed.stream
        ));
    }
    render(family, &parsed, &turn.respond, record.seq).await
}

async fn render(family: Family, parsed: &Parsed, respond: &Respond, seq: u64) -> Response {
    if respond.fault == Some(Fault::Stall) {
        tokio::time::sleep(Duration::from_millis(respond.stall_ms.unwrap_or_default())).await;
    }
    if let Some(status) = respond.status {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response = error(family, status, "injected", "scripted failure");
        if let Some(after) = respond.retry_after_seconds
            && let Ok(value) = HeaderValue::from_str(&after.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        return response;
    }
    let cut = (respond.fault == Some(Fault::DisconnectAfterBytes))
        .then(|| respond.fault_bytes.unwrap_or_default());
    match family.render(parsed, respond, parsed.stream, seq) {
        Rendered::Json(value) => {
            let bytes = value.to_string().into_bytes();
            let body = match cut {
                Some(n) => truncated(vec![bytes], n, 0),
                None => Body::from(bytes),
            };
            ([(header::CONTENT_TYPE, "application/json")], body).into_response()
        }
        Rendered::Events(frames) => {
            let frames = frames.into_iter().map(String::into_bytes).collect();
            let body = truncated(frames, cut.unwrap_or(usize::MAX), respond.chunk_delay_ms);
            (
                [
                    (header::CONTENT_TYPE, "text/event-stream"),
                    (header::CACHE_CONTROL, "no-cache"),
                ],
                body,
            )
                .into_response()
        }
    }
}

/// A body that sends `frames` with `delay_ms` between them and breaks the
/// connection once `limit` bytes have been sent.
fn truncated(frames: Vec<Vec<u8>>, limit: usize, delay_ms: u64) -> Body {
    let stream = futures_util::stream::unfold(
        (frames.into_iter(), 0_usize, true),
        move |(mut rest, sent, first)| async move {
            if sent >= limit {
                return if limit == usize::MAX {
                    None
                } else {
                    Some((
                        Err(std::io::Error::other("injected disconnect")),
                        (rest, sent, false),
                    ))
                };
            }
            let frame = rest.next()?;
            if !first && delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let take = frame.len().min(limit - sent);
            let chunk = Bytes::copy_from_slice(&frame[..take]);
            Some((Ok::<_, std::io::Error>(chunk), (rest, sent + take, false)))
        },
    );
    Body::from_stream(stream)
}
