//! `andromeda-mock-upstream`: a scripted stand-in for the model providers
//! (T17 §4.3). It answers on the providers' real host names inside an
//! internal Docker network, so the gateway's built-in registry is tested
//! unchanged: routing, credential injection and streaming pass-through.
//!
//! The scenario is chosen by the model name `<prefix>mock-<scenario>`
//! (`claude-mock-smoke`, `gemini-mock-smoke`, `gpt-mock-smoke`; see
//! [`scenario::scenario_name`]); the turn is the number of assistant
//! messages in the request history. The server keeps no conversation
//! state, so retries and concurrent tests are safe; only `fail_times`
//! counts requests.

pub mod families;
pub mod scenario;
pub mod serve;
pub mod shapes;
pub mod tls;

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use families::{Family, Parsed, Rendered};
use scenario::{Fault, Padding, Respond, Scenario};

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

/// The largest request body the mock reads. The gateway forwards at most
/// 16 MiB (T05 §4.6.3 G6); a larger body is answered 413 and logged.
pub const MAX_REQUEST_BYTES: usize = 32 << 20;

/// What the log shows instead of a value it must not hold.
pub const REDACTED: &str = "<redacted>";

/// Headers that carry credentials; only the host's own may appear.
const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "x-goog-api-key",
    "api-key",
    "proxy-authorization",
    "cookie",
];

/// Request headers whose values the log keeps; every other value is
/// redacted, and so is a kept value that contains a key or a gateway token.
const LOGGED_HEADER_VALUES: &[&str] = &[
    "accept",
    "accept-encoding",
    "anthropic-beta",
    "anthropic-version",
    "content-length",
    "content-type",
    "host",
    "transfer-encoding",
];

/// Query parameters whose values the log keeps.
const LOGGED_QUERY_VALUES: &[&str] = &["alt", "beta"];

/// The gateway token prefix (T05 §4.6.2) and its percent- and
/// JSON-escaped forms, matched without regard to ASCII case.
const TOKEN_MARKERS: &[&[u8]] = &[b"agw_", b"agw%5f", b"agw\\u005f"];

/// The credential a host expects (`expected-keys.toml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expected {
    /// The family's own header (`x-api-key`, `authorization: Bearer`,
    /// `x-goog-api-key`) carrying this key.
    Key(String),
    /// This header (lowercase) with exactly this value.
    Header { name: String, value: String },
    /// No credential at all (a `local` provider without a secret).
    None,
}

impl Expected {
    /// Strings the log must never show.
    fn secrets(&self) -> Vec<&str> {
        match self {
            Self::Key(key) => vec![key.as_str()],
            Self::Header { value, .. } => {
                let mut out = vec![value.as_str()];
                if let Some(last) = value.split_whitespace().last()
                    && last.len() >= 8
                {
                    out.push(last);
                }
                out
            }
            Self::None => Vec::new(),
        }
    }
}

/// How the credential of one request was judged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthRecord {
    /// The header the host expects; `None` for a host without a key.
    pub header: Option<String>,
    /// First 8 hex characters of the presented key's sha256; never the key.
    pub key_sha256_prefix: Option<String>,
    pub ok: bool,
}

/// Which kind of endpoint a request reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Endpoint {
    Generate,
    CountTokens,
    Models,
}

/// One request as `GET /_mock/requests` shows it. Keys and gateway tokens
/// never appear in it: header and query values are redacted unless listed
/// as harmless, and harmless ones are redacted too if they hold either.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordedRequest {
    pub seq: u64,
    pub host: String,
    pub method: String,
    pub path: String,
    /// `name=value` pairs; values other than `alt` and `beta` are redacted.
    pub query: Vec<String>,
    /// Every request header name with its value or `<redacted>`.
    pub headers: BTreeMap<String, String>,
    pub body_bytes: usize,
    pub endpoint: Option<Endpoint>,
    pub family: Option<Family>,
    pub model: Option<String>,
    pub scenario: Option<String>,
    pub turn: Option<usize>,
    /// The request's number for its scenario and turn, when `fail_times`
    /// counts them.
    pub attempt: Option<u32>,
    pub stream_requested: Option<bool>,
    pub stream_scripted: Option<bool>,
    pub auth: Option<AuthRecord>,
    pub other_credentials: Vec<String>,
    /// Where a gateway token (`agw_`) appeared: `path`, `query`,
    /// `header:<name>` or `body`. Must stay empty.
    pub gateway_token_hits: Vec<String>,
    pub mismatch: Option<String>,
    /// How each tool result in the conversation begins (`<id or name>:
    /// <120 chars>`, gateway tokens redacted), so a run can say what an
    /// attempt got back (item 51).
    pub tool_results: Vec<String>,
    pub warnings: Vec<String>,
    pub status: u16,
}

/// Shared state.
pub struct Mock {
    scenarios: RwLock<BTreeMap<String, Arc<Scenario>>>,
    /// Where `POST /_mock/reload` reads the scenarios again from; none
    /// unless [`Mock::reload_from`] set it.
    scenario_dir: Mutex<Option<PathBuf>>,
    /// Host name → the credential the gateway must inject.
    keys: BTreeMap<String, Expected>,
    log: Mutex<Vec<RecordedRequest>>,
    /// (scenario, turn) → requests so far, for `fail_times`.
    attempts: Mutex<BTreeMap<(String, usize), u32>>,
    seq: AtomicU64,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum KeyEntry {
    Key(String),
    Header(HeaderEntry),
    None(NoKeyEntry),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderEntry {
    header: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoKeyEntry {
    none: bool,
}

impl Mock {
    #[must_use]
    pub fn new(
        scenarios: BTreeMap<String, Scenario>,
        keys: BTreeMap<String, Expected>,
    ) -> Arc<Self> {
        Arc::new(Self {
            scenarios: RwLock::new(shared(scenarios)),
            scenario_dir: Mutex::new(None),
            keys,
            log: Mutex::new(Vec::new()),
            attempts: Mutex::new(BTreeMap::new()),
            seq: AtomicU64::new(0),
        })
    }

    /// Parse `expected-keys.toml`: `[keys]` maps host names to a key
    /// string (sent in the family's own header), to
    /// `{ header = "…", value = "…" }`, or to `{ none = true }`.
    ///
    /// # Errors
    /// Malformed TOML, an unsupported schema, an empty host, key or value,
    /// an invalid header, or `none = false`.
    pub fn parse_keys(text: &str) -> Result<BTreeMap<String, Expected>, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct File {
            schema: u32,
            keys: BTreeMap<String, KeyEntry>,
        }
        let file: File = toml::from_str(text).map_err(|e| e.to_string())?;
        if file.schema != 1 {
            return Err(format!("unsupported schema {}", file.schema));
        }
        let mut out = BTreeMap::new();
        for (host, entry) in file.keys {
            if host.is_empty() {
                return Err("an empty host name".into());
            }
            let expected = match entry {
                KeyEntry::Key(key) if key.is_empty() => {
                    return Err(format!("{host}: the key is empty"));
                }
                KeyEntry::Key(key) => Expected::Key(key),
                KeyEntry::Header(HeaderEntry { header, value }) => {
                    let name = header.to_ascii_lowercase();
                    if HeaderName::from_bytes(name.as_bytes()).is_err() {
                        return Err(format!("{host}: {header:?} is not a header name"));
                    }
                    if value.is_empty() || HeaderValue::from_str(&value).is_err() {
                        return Err(format!("{host}: the header value is empty or invalid"));
                    }
                    Expected::Header { name, value }
                }
                KeyEntry::None(NoKeyEntry { none: true }) => Expected::None,
                KeyEntry::None(NoKeyEntry { none: false }) => {
                    return Err(format!("{host}: none must be true; give a key instead"));
                }
            };
            out.insert(host, expected);
        }
        Ok(out)
    }

    fn record(&self, record: RecordedRequest) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record);
    }

    /// Requests that have arrived since the mock started, counted before
    /// they are answered: a request still in its `stall` is counted here
    /// but not yet in [`Mock::requests`]. A reset does not zero it.
    #[must_use]
    pub fn arrived(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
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
        self.attempts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Count one more request for `scenario`'s turn and return its number.
    fn attempt(&self, scenario: &str, turn: usize) -> u32 {
        let mut attempts = self.attempts.lock().unwrap_or_else(PoisonError::into_inner);
        let count = attempts.entry((scenario.to_owned(), turn)).or_insert(0);
        *count = count.saturating_add(1);
        *count
    }

    /// `text` without any configured key or gateway token.
    fn scrub(&self, text: &str) -> String {
        let mut secrets: Vec<&str> = self
            .keys
            .values()
            .flat_map(Expected::secrets)
            .filter(|s| !s.is_empty())
            .collect();
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        let mut out = text.to_owned();
        for secret in secrets {
            if out.contains(secret) {
                out = out.replace(secret, REDACTED);
            }
        }
        redact_tokens(&out)
    }

    fn lookup(&self, family: Family, model: &str) -> Option<Arc<Scenario>> {
        let name = scenario::scenario_name(model)?;
        self.scenarios
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .filter(|s| s.allows(family))
            .cloned()
    }

    /// Let `POST /_mock/reload` read the scenarios again from `dir` (the
    /// injection corpus swaps one scenario file per case, T17 §4.6; the
    /// mock keeps its CA, which a restart would replace).
    pub fn reload_from(&self, dir: PathBuf) {
        *self
            .scenario_dir
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(dir);
    }

    /// Read the scenario directory again and replace the scenarios, all or
    /// nothing; the request log and the attempt counts are left alone
    /// (`/_mock/reset` clears those).
    ///
    /// # Errors
    /// No directory was given, or a scenario in it does not load.
    pub fn reload(&self) -> Result<usize, String> {
        let dir = self
            .scenario_dir
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| "this mock reloads no scenario directory".to_owned())?;
        let scenarios = scenario::load_dir(&dir)?;
        let count = scenarios.len();
        *self
            .scenarios
            .write()
            .unwrap_or_else(PoisonError::into_inner) = shared(scenarios);
        Ok(count)
    }
}

/// Where a token marker starts at `at`, the marker's length.
fn token_marker_at(bytes: &[u8], at: usize) -> Option<usize> {
    TOKEN_MARKERS
        .iter()
        .find(|m| {
            bytes
                .get(at..at + m.len())
                .is_some_and(|w| w.eq_ignore_ascii_case(m))
        })
        .map(|m| m.len())
}

/// Whether `bytes` holds a gateway token marker.
#[must_use]
pub fn contains_token(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| b.eq_ignore_ascii_case(&b'a'))
        .any(|(at, _)| token_marker_at(bytes, at).is_some())
}

/// `text` with every gateway token replaced by `agw_<redacted>`.
fn redact_tokens(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut at, mut copied) = (0, 0);
    while at < bytes.len() {
        // A marker starts with an ASCII byte, so `at` is a char boundary.
        let Some(len) = token_marker_at(bytes, at) else {
            at += 1;
            continue;
        };
        let mut end = at + len;
        while bytes.get(end).is_some_and(u8::is_ascii_alphanumeric) {
            end += 1;
        }
        out.push_str(&text[copied..at]);
        out.push_str("agw_");
        out.push_str(REDACTED);
        at = end;
        copied = end;
    }
    out.push_str(&text[copied..]);
    out
}

/// The provider-facing router.
pub fn upstream(mock: Arc<Mock>) -> Router {
    Router::new().fallback(handle).with_state(mock)
}

/// The control router (`/_mock/…`), served on its own port. It has no
/// authentication: never expose it to the system under test.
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
        .route(
            "/_mock/reload",
            post(|State(m): State<Arc<Mock>>| async move {
                match m.reload() {
                    Ok(_) => StatusCode::NO_CONTENT.into_response(),
                    Err(e) => (StatusCode::UNPROCESSABLE_ENTITY, format!("{e}\n")).into_response(),
                }
            }),
        )
        .with_state(mock)
}

fn shared(scenarios: BTreeMap<String, Scenario>) -> BTreeMap<String, Arc<Scenario>> {
    scenarios
        .into_iter()
        .map(|(name, scenario)| (name, Arc::new(scenario)))
        .collect()
}

enum Route {
    Generate {
        family: Family,
        path_model: Option<String>,
        path_stream: bool,
    },
    CountTokens {
        family: Family,
        path_model: Option<String>,
    },
    Models {
        family: Family,
        model: Option<String>,
    },
}

impl Route {
    const fn family(&self) -> Family {
        match self {
            Self::Generate { family, .. }
            | Self::CountTokens { family, .. }
            | Self::Models { family, .. } => *family,
        }
    }

    const fn endpoint(&self) -> Endpoint {
        match self {
            Self::Generate { .. } => Endpoint::Generate,
            Self::CountTokens { .. } => Endpoint::CountTokens,
            Self::Models { .. } => Endpoint::Models,
        }
    }
}

fn route(method: &Method, path: &str, host: &str) -> Option<Route> {
    if *method == Method::POST {
        if path == "/v1/messages" {
            return Some(Route::Generate {
                family: Family::Anthropic,
                path_model: None,
                path_stream: false,
            });
        }
        if path == "/v1/messages/count_tokens" {
            return Some(Route::CountTokens {
                family: Family::Anthropic,
                path_model: None,
            });
        }
        if path.ends_with("/chat/completions") {
            return Some(Route::Generate {
                family: Family::Openai,
                path_model: None,
                path_stream: false,
            });
        }
        let (model, verb) = path.strip_prefix("/v1beta/models/")?.split_once(':')?;
        let path_model = Some(model.to_owned());
        return match verb {
            "generateContent" | "streamGenerateContent" => Some(Route::Generate {
                family: Family::Gemini,
                path_model,
                path_stream: verb == "streamGenerateContent",
            }),
            "countTokens" => Some(Route::CountTokens {
                family: Family::Gemini,
                path_model,
            }),
            _ => None,
        };
    }
    if *method == Method::GET {
        let family = match host {
            "api.anthropic.com" => Family::Anthropic,
            "generativelanguage.googleapis.com" => Family::Gemini,
            _ => Family::Openai,
        };
        if path.ends_with("/models") {
            return Some(Route::Models {
                family,
                model: None,
            });
        }
        if let Some((_, model)) = path.split_once("/models/")
            && !model.is_empty()
        {
            return Some(Route::Models {
                family,
                model: Some(model.to_owned()),
            });
        }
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

fn json_response(status: StatusCode, body: Vec<u8>) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// An error the mock itself raises (not a scripted one); `x-mock-error`
/// names it.
fn mock_error(family: Family, status: StatusCode, kind: &str, message: &str) -> Response {
    let body = family.error(status.as_u16(), None, &format!("{kind}: {message}"));
    let mut response = json_response(status, body.to_string().into_bytes());
    if let Ok(value) = HeaderValue::from_str(kind) {
        response.headers_mut().insert("x-mock-error", value);
    }
    response
}

fn query_pairs(uri: &Uri) -> impl Iterator<Item = &str> {
    uri.query()
        .into_iter()
        .flat_map(|q| q.split('&'))
        .filter(|p| !p.is_empty())
}

fn logged_query(mock: &Mock, uri: &Uri) -> Vec<String> {
    query_pairs(uri)
        .map(|pair| {
            let (name, value) = pair
                .split_once('=')
                .map_or((pair, None), |(n, v)| (n, Some(v)));
            let name = mock.scrub(name);
            match value {
                None => name,
                Some(v) if LOGGED_QUERY_VALUES.contains(&name.as_str()) && mock.scrub(v) == v => {
                    format!("{name}={v}")
                }
                Some(_) => format!("{name}={REDACTED}"),
            }
        })
        .collect()
}

fn logged_headers(mock: &Mock, headers: &HeaderMap) -> BTreeMap<String, String> {
    headers
        .keys()
        .map(|name| {
            let shown = if LOGGED_HEADER_VALUES.contains(&name.as_str()) {
                let joined = headers
                    .get_all(name)
                    .iter()
                    .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                    .collect::<Vec<_>>()
                    .join(", ");
                if mock.scrub(&joined) == joined {
                    joined
                } else {
                    REDACTED.to_owned()
                }
            } else {
                REDACTED.to_owned()
            };
            (name.as_str().to_owned(), shown)
        })
        .collect()
}

fn token_hits(uri: &Uri, headers: &HeaderMap) -> Vec<String> {
    let mut hits = Vec::new();
    if contains_token(uri.path().as_bytes()) {
        hits.push("path".to_owned());
    }
    if uri.query().is_some_and(|q| contains_token(q.as_bytes())) {
        hits.push("query".to_owned());
    }
    for name in headers.keys() {
        if headers
            .get_all(name)
            .iter()
            .any(|v| contains_token(v.as_bytes()))
        {
            hits.push(format!("header:{name}"));
        }
    }
    hits
}

async fn handle(State(mock): State<Arc<Mock>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let host = parts
        .headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| parts.uri.host())
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or_default()
        .to_owned();
    let seq = mock.seq.fetch_add(1, Ordering::Relaxed) + 1;
    let mut record = RecordedRequest {
        seq,
        host,
        method: parts.method.to_string(),
        path: mock.scrub(parts.uri.path()),
        query: logged_query(&mock, &parts.uri),
        headers: logged_headers(&mock, &parts.headers),
        body_bytes: 0,
        endpoint: None,
        family: None,
        model: None,
        scenario: None,
        turn: None,
        attempt: None,
        stream_requested: None,
        stream_scripted: None,
        auth: None,
        other_credentials: Vec::new(),
        gateway_token_hits: token_hits(&parts.uri, &parts.headers),
        mismatch: None,
        tool_results: Vec::new(),
        warnings: Vec::new(),
        status: 404,
    };
    let mut response = if let Ok(body) = axum::body::to_bytes(body, MAX_REQUEST_BYTES).await {
        record.body_bytes = body.len();
        if contains_token(&body) {
            record.gateway_token_hits.push("body".to_owned());
        }
        respond(&mock, &mut record, &parts, &body).await
    } else {
        record.mismatch = Some(format!(
            "the request body is unreadable or over {MAX_REQUEST_BYTES} bytes"
        ));
        (StatusCode::PAYLOAD_TOO_LARGE, "request body too large\n").into_response()
    };
    if let Some(name) = record.family.and_then(Family::request_id_header)
        && !response.headers().contains_key(name)
        && let Ok(value) = HeaderValue::from_str(&format!("req_mock_{seq}"))
    {
        response.headers_mut().insert(name, value);
    }
    record.status = response.status().as_u16();
    mock.record(record);
    response
}

struct AuthOutcome {
    ok: bool,
    /// The credential header as received, for `echo_auth`.
    received: String,
}

fn check_auth(
    mock: &Mock,
    record: &mut RecordedRequest,
    family: Family,
    uri: &Uri,
    headers: &HeaderMap,
) -> AuthOutcome {
    let expected = mock.keys.get(&record.host);
    let own = match expected {
        Some(Expected::Header { name, .. }) => Some(name.as_str()),
        Some(Expected::None) => None,
        Some(Expected::Key(_)) | None => Some(family.auth_header()),
    };
    let raw = own
        .and_then(|h| headers.get(h))
        .and_then(|v| v.to_str().ok());
    let presented = match expected {
        Some(Expected::Header { .. }) => raw.map(str::to_owned),
        _ => raw.and_then(|v| family.key_from_header(v)),
    };
    let mut others: Vec<String> = CREDENTIAL_HEADERS
        .iter()
        .filter(|h| Some(**h) != own && headers.contains_key(**h))
        .map(|h| (*h).to_owned())
        .collect();
    if let Some(own) = own
        && headers.get_all(own).iter().count() > 1
    {
        others.push(format!("repeated:{own}"));
    }
    if query_pairs(uri).any(|p| p == "key" || p.starts_with("key=")) {
        others.push("query:key".to_owned());
    }
    let ok = others.is_empty()
        && match expected {
            Some(Expected::Key(key)) => presented.as_deref() == Some(key.as_str()),
            Some(Expected::Header { value, .. }) => presented.as_deref() == Some(value.as_str()),
            Some(Expected::None) => true,
            None => false,
        };
    record.other_credentials = others;
    record.auth = Some(AuthRecord {
        header: own.map(str::to_owned),
        key_sha256_prefix: presented.as_deref().map(sha_prefix),
        ok,
    });
    let received = match (own, raw) {
        (Some(h), Some(v)) => format!("{h}: {v}"),
        (Some(h), None) => format!("no {h} header"),
        (None, _) => "no credential".to_owned(),
    };
    AuthOutcome { ok, received }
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
                    // How it begins, tokens redacted: a scripted turn that
                    // got something else (a refused fetch, an unknown tool)
                    // says what (item 51).
                    let begins: String = result.content.chars().take(200).collect();
                    return Some(format!(
                        "tool result for {id:?} does not contain {needle:?}; it begins {:?}",
                        redact_tokens(&begins)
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
    parts: &Parts,
    body: &Bytes,
) -> Response {
    let Some(route) = route(&parts.method, parts.uri.path(), &record.host) else {
        return (StatusCode::NOT_FOUND, "no such mock route\n").into_response();
    };
    let family = route.family();
    record.family = Some(family);
    record.endpoint = Some(route.endpoint());
    let auth = check_auth(mock, record, family, &parts.uri, &parts.headers);
    if !auth.ok {
        return mock_error(
            family,
            StatusCode::UNAUTHORIZED,
            "invalid_api_key",
            "unexpected credentials",
        );
    }
    if family == Family::Anthropic && !parts.headers.contains_key("anthropic-version") {
        record.mismatch = Some("no anthropic-version header".into());
        return mock_error(
            family,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "anthropic-version: header is required",
        );
    }
    match route {
        Route::Models { family, model } => models(mock, record, family, model.as_deref()),
        Route::CountTokens { family, path_model } => {
            count_tokens(mock, record, family, path_model.as_deref(), body)
        }
        Route::Generate {
            family,
            path_model,
            path_stream,
        } => {
            if path_stream && !query_pairs(&parts.uri).any(|p| p == "alt=sse") {
                record.mismatch = Some("streamGenerateContent without alt=sse".into());
                return mock_error(
                    family,
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "the mock streams only with alt=sse",
                );
            }
            let parsed = match parse(family, body, path_model.as_deref(), path_stream) {
                Ok(parsed) => parsed,
                Err(message) => return bad_request(family, &message),
            };
            generate(mock, record, family, &parsed, &auth).await
        }
    }
}

fn parse(
    family: Family,
    body: &Bytes,
    path_model: Option<&str>,
    path_stream: bool,
) -> Result<Parsed, String> {
    serde_json::from_slice(body)
        .map_err(|e| e.to_string())
        .and_then(|value| family.parse(&value, path_model, path_stream))
}

fn bad_request(family: Family, message: &str) -> Response {
    mock_error(family, StatusCode::BAD_REQUEST, "invalid_request", message)
}

fn models(
    mock: &Mock,
    record: &mut RecordedRequest,
    family: Family,
    model: Option<&str>,
) -> Response {
    let Some(model) = model else {
        let names: Vec<String> = mock
            .scenarios
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|s| s.allows(family))
            .map(|s| family.model_name(&s.name))
            .collect();
        return axum::Json(family.models(&names)).into_response();
    };
    record.model = Some(mock.scrub(model));
    match mock.lookup(family, model) {
        Some(scenario) => {
            record.scenario = Some(scenario.name.clone());
            axum::Json(family.model(model)).into_response()
        }
        None => mock_error(
            family,
            StatusCode::NOT_FOUND,
            "model_not_found",
            "no scenario for this model",
        ),
    }
}

/// `count_tokens` and `:countTokens`: the turn's scripted input (cached
/// included), or a quarter of the body length without one. Faults and
/// expectations do not apply.
fn count_tokens(
    mock: &Mock,
    record: &mut RecordedRequest,
    family: Family,
    path_model: Option<&str>,
    body: &Bytes,
) -> Response {
    let parsed = match parse(family, body, path_model, false) {
        Ok(parsed) => parsed,
        Err(message) => return bad_request(family, &message),
    };
    record.model = Some(mock.scrub(&parsed.model));
    let Some(scenario) = mock.lookup(family, &parsed.model) else {
        return mock_error(
            family,
            StatusCode::NOT_FOUND,
            "model_not_found",
            "no scenario for this model",
        );
    };
    record.scenario = Some(scenario.name.clone());
    record.turn = Some(parsed.assistant_turns);
    let estimate = u64::try_from(body.len().div_ceil(4)).unwrap_or(u64::MAX);
    let tokens = scenario
        .turns
        .get(parsed.assistant_turns)
        .and_then(|t| t.respond.usage)
        .map_or(estimate, |u| u.prompt());
    axum::Json(family.count_tokens(tokens)).into_response()
}

async fn generate(
    mock: &Mock,
    record: &mut RecordedRequest,
    family: Family,
    parsed: &Parsed,
    auth: &AuthOutcome,
) -> Response {
    record.model = Some(mock.scrub(&parsed.model));
    record.stream_requested = Some(parsed.stream);
    let Some(scenario) = mock.lookup(family, &parsed.model) else {
        return mock_error(
            family,
            StatusCode::NOT_FOUND,
            "model_not_found",
            "no scenario for this model",
        );
    };
    record.scenario = Some(scenario.name.clone());
    record.turn = Some(parsed.assistant_turns);
    record.tool_results = parsed
        .tool_results
        .iter()
        .map(|r| {
            let begins: String = r.content.chars().take(120).collect();
            let who = r.id.as_deref().or(r.name.as_deref()).unwrap_or("?");
            format!("{who}: {}", redact_tokens(&begins))
        })
        .collect();
    let Some(turn) = scenario.turns.get(parsed.assistant_turns) else {
        record.mismatch = Some("scenario_exhausted".into());
        return mock_error(
            family,
            StatusCode::INTERNAL_SERVER_ERROR,
            "scenario_exhausted",
            "the script has no more turns",
        );
    };
    record.stream_scripted = Some(turn.respond.stream);
    if let Some(mismatch) = check_expect(parsed, &turn.expect) {
        record.mismatch = Some(mismatch.clone());
        return mock_error(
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
    let respond = &turn.respond;
    let mut failing = respond.status.is_some() || respond.fault.is_some();
    if let Some(times) = respond.fail_times {
        let attempt = mock.attempt(&scenario.name, parsed.assistant_turns);
        record.attempt = Some(attempt);
        failing = attempt <= times;
    }
    let healthy;
    let respond = if failing {
        respond
    } else {
        healthy = Respond {
            status: None,
            fault: None,
            fault_bytes: None,
            stall_ms: None,
            ..respond.clone()
        };
        &healthy
    };
    let mut response = render(record, family, parsed, respond, &auth.received).await;
    let mut seen = HashSet::new();
    for (name, value) in respond.header_pairs() {
        if seen.insert(name.clone()) {
            response.headers_mut().insert(name, value);
        } else {
            response.headers_mut().append(name, value);
        }
    }
    response
}

/// `bytes` (a JSON object) padded to `target` bytes with whitespace after
/// the opening or before the closing brace.
fn pad_json(mut bytes: Vec<u8>, target: Option<usize>, padding: Padding) -> Vec<u8> {
    let missing = target.map_or(0, |t| t.saturating_sub(bytes.len()));
    if missing == 0 || bytes.len() < 2 {
        return bytes;
    }
    let at = match padding {
        Padding::Leading => 1,
        Padding::Trailing => bytes.len() - 1,
    };
    bytes.splice(at..at, std::iter::repeat_n(b' ', missing));
    bytes
}

/// SSE `frames` padded to at least `target` bytes with one comment line in
/// the first frame, or in the last frame that mentions usage.
fn pad_events(frames: Vec<String>, target: Option<usize>, padding: Padding) -> Vec<Vec<u8>> {
    let mut frames: Vec<Vec<u8>> = frames.into_iter().map(String::into_bytes).collect();
    let total: usize = frames.iter().map(Vec::len).sum();
    let missing = target.map_or(0, |t| t.saturating_sub(total));
    if missing == 0 || frames.is_empty() {
        return frames;
    }
    let index = match padding {
        Padding::Leading => 0,
        Padding::Trailing => frames
            .iter()
            .rposition(|f| f.windows(5).any(|w| w == b"usage"))
            .unwrap_or(frames.len() - 1),
    };
    let mut comment = vec![b':'];
    comment.extend(std::iter::repeat_n(b' ', missing.saturating_sub(2)));
    comment.push(b'\n');
    frames[index].splice(0..0, comment);
    frames
}

fn scripted_status(family: Family, status: u16, respond: &Respond, received: &str) -> Response {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = if status < 400 {
        let body = vec![b' '; respond.body_bytes.unwrap_or(0)];
        (code, Body::from(body)).into_response()
    } else {
        let mut message = format!("scripted {status}");
        if respond.echo_auth {
            message.push_str("; received ");
            message.push_str(received);
        }
        let body = family.error(status, respond.error_type.as_deref(), &message);
        let bytes = pad_json(
            body.to_string().into_bytes(),
            respond.body_bytes,
            respond.padding.unwrap_or_default(),
        );
        json_response(code, bytes)
    };
    if let Some(after) = respond.retry_after_seconds
        && let Ok(value) = HeaderValue::from_str(&after.to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// Warn when a disconnect would come only after the whole body: the mock
/// then breaks the connection right after the last byte.
fn note_late_cut(record: &mut RecordedRequest, cut: Option<usize>, total: usize) {
    if let Some(cut) = cut
        && cut >= total
    {
        let warning = format!(
            "fault_bytes {cut} >= body length {total}: the connection breaks after the whole body"
        );
        eprintln!(
            "andromeda-mock-upstream: scenario {}: {warning}",
            record.scenario.as_deref().unwrap_or("?")
        );
        record.warnings.push(warning);
    }
}

async fn render(
    record: &mut RecordedRequest,
    family: Family,
    parsed: &Parsed,
    respond: &Respond,
    received: &str,
) -> Response {
    if respond.fault == Some(Fault::Stall) {
        tokio::time::sleep(Duration::from_millis(respond.stall_ms.unwrap_or_default())).await;
    }
    if let Some(status) = respond.status {
        return scripted_status(family, status, respond, received);
    }
    let padding = respond.padding.unwrap_or_default();
    if respond.fault == Some(Fault::ErrorEvent) && !parsed.stream {
        let body = family.error(500, respond.error_type.as_deref(), "scripted error event");
        let bytes = pad_json(body.to_string().into_bytes(), respond.body_bytes, padding);
        return json_response(StatusCode::INTERNAL_SERVER_ERROR, bytes);
    }
    let cut = (respond.fault == Some(Fault::DisconnectAfterBytes))
        .then(|| respond.fault_bytes.unwrap_or_default());
    match family.render(parsed, respond, parsed.stream, record.seq) {
        Rendered::Json(value) => {
            let bytes = pad_json(value.to_string().into_bytes(), respond.body_bytes, padding);
            note_late_cut(record, cut, bytes.len());
            let body = if cut.is_some() {
                body_stream(vec![bytes], cut, 0)
            } else {
                Body::from(bytes)
            };
            ([(header::CONTENT_TYPE, "application/json")], body).into_response()
        }
        Rendered::Events(frames) => {
            let frames = pad_events(frames, respond.body_bytes, padding);
            note_late_cut(record, cut, frames.iter().map(Vec::len).sum());
            (
                [
                    (header::CONTENT_TYPE, "text/event-stream"),
                    (header::CACHE_CONTROL, "no-cache"),
                ],
                body_stream(frames, cut, respond.chunk_delay_ms),
            )
                .into_response()
        }
    }
}

/// A body that sends `frames` with `delay_ms` between them and, with a
/// `cut`, breaks the connection once that many bytes have been sent (or
/// after the last byte if the body is shorter).
fn body_stream(frames: Vec<Vec<u8>>, cut: Option<usize>, delay_ms: u64) -> Body {
    let disconnect = || Err(std::io::Error::other("injected disconnect"));
    let stream = futures_util::stream::unfold(
        (frames.into_iter(), 0_usize, true, false),
        move |(mut rest, sent, first, done)| async move {
            if done {
                return None;
            }
            if cut.is_some_and(|limit| sent >= limit) {
                return Some((disconnect(), (rest, sent, false, true)));
            }
            let Some(frame) = rest.next() else {
                return cut.map(|_| (disconnect(), (rest, sent, false, true)));
            };
            if !first && delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let take = cut.map_or(frame.len(), |limit| frame.len().min(limit - sent));
            let chunk = Bytes::copy_from_slice(&frame[..take]);
            Some((Ok(chunk), (rest, sent + take, false, false)))
        },
    );
    Body::from_stream(stream)
}
