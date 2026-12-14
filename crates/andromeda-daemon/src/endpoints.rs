//! Endpoint table and access control (T04 §4.5, 00 §4.3).
//!
//! A route can only be registered through [`router`], which takes an entry of
//! [`ENDPOINTS`], and every entry carries a non-empty principal list checked
//! at compile time. An unprotected route is therefore not representable.
//!
//! Layer order, outermost first: API version header → identify the caller
//! (401) → per-UID rate limit (429) → endpoint principal list (403) →
//! emergency stop (503) → request body limit (400) → handler. A request that
//! fails a layer never reaches the next one or any store.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use andromeda_core::Principal;
use axum::Extension;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::MethodRouter;
use axum::{Json, Router};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};

use crate::listen::{Caller, Identifier, identify_caller};
use crate::peer::ListenerKind;

/// Response header on every control-plane response (00 §4.1).
pub const API_VERSION_HEADER: &str = "x-andromeda-api-version";

/// Body limit of the secret endpoints (T05 §4.3).
pub const SECRET_BODY_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoppedBehaviour {
    Allow,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyLimit {
    /// `[limits] request_body_bytes`.
    Default,
    /// `[limits] change_body_bytes`.
    Change,
    /// [`SECRET_BODY_BYTES`].
    Secret,
    /// No body is accepted.
    None,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// `None` matches every method (the v0.1 task routes).
    method: Option<&'static str>,
    path: &'static str,
    principals: &'static [Principal],
    when_stopped: StoppedBehaviour,
    body_limit: BodyLimit,
}

impl Endpoint {
    /// Private: entries exist only in [`ENDPOINTS`].
    ///
    /// # Panics
    /// At compile time, when `principals` is empty.
    #[must_use]
    const fn new(
        method: Option<&'static str>,
        path: &'static str,
        principals: &'static [Principal],
        when_stopped: StoppedBehaviour,
        body_limit: BodyLimit,
    ) -> Self {
        assert!(!principals.is_empty(), "an endpoint needs principals");
        Self {
            method,
            path,
            principals,
            when_stopped,
            body_limit,
        }
    }

    /// # Panics
    /// Never: the table only holds valid method tokens, which a test enumerates.
    #[must_use]
    pub fn method(&self) -> Option<Method> {
        self.method
            .map(|m| Method::from_bytes(m.as_bytes()).expect("a valid method"))
    }

    #[must_use]
    pub const fn path(&self) -> &'static str {
        self.path
    }

    #[must_use]
    pub const fn principals(&self) -> &'static [Principal] {
        self.principals
    }

    #[must_use]
    pub const fn when_stopped(&self) -> StoppedBehaviour {
        self.when_stopped
    }

    #[must_use]
    pub const fn body_limit(&self) -> BodyLimit {
        self.body_limit
    }

    #[must_use]
    pub fn allows(&self, principal: Principal) -> bool {
        self.principals.contains(&principal)
    }

    /// Whether a handler cuts this row's answer down for `viewer`
    /// ([`VIEWER_REDACTORS`]). A row that admits `viewer` without one
    /// answers it 403 (coordinator, 2026-12-06).
    #[must_use]
    pub fn viewer_redacted(&self) -> bool {
        VIEWER_REDACTORS.iter().any(|(path, _)| *path == self.path)
    }
}

/// The rows whose handler shows `viewer` only what it may see, and where
/// (coordinator, 2026-12-06). The table admitting `viewer` is not enough:
/// a row without an entry here answers `viewer` 403, so a new read-only
/// route cannot leak to the unauthenticated listener by being mounted.
pub const VIEWER_REDACTORS: &[(&str, &str)] = &[
    (
        "/v2/health",
        "health: the kernel's state, versions and counts, no session data",
    ),
    ("/v2/whoami", "whoami: the caller's own identity"),
    (
        "/v2/audit",
        "audit_wire::query: F06's allowlist for viewer (T03-11)",
    ),
    (
        "/v2/approvals",
        "approvals_api::render: F04 §5.4's outline (T04-10)",
    ),
    (
        "/v2/approvals/{id}",
        "approvals_api::render: F04 §5.4's outline (T04-10)",
    ),
    (
        "/v2/services",
        "services::list: each service's name, criticality and state only",
    ),
];

/// Why a row of [`ENDPOINTS`] has no handler in this build ([`UNSERVED`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unserved {
    /// Not served in this build, with the document that says so.
    NotServed(&'static str),
    /// Mounted by a pull request not on `main` yet; whichever lands second
    /// removes the entry.
    Pending(&'static str),
}

/// The rows of [`ENDPOINTS`] this build does not mount (they answer 404),
/// each with why (release item 41). `tests/boot.rs`'s
/// `every_endpoint_row_is_served_or_marked_unserved` fails for a row that
/// is neither mounted nor listed here, and for one that is both: a row
/// cannot be left 404 unnoticed, and one that gets a handler leaves the
/// list.
pub const UNSERVED: &[(&str, &str, Unserved)] = {
    use Unserved::{NotServed, Pending};
    const SIGNED: Unserved = NotServed(
        "signed approvals: v0.4, with T16 (T04 §4.5, coordinator 2026-12-06); the rows stay as \
         00 §4.3 has them",
    );
    const SESSIONS: Unserved = Pending("release item 42 (a8): the /v2/sessions routes");
    const MODELS: Unserved = Pending("#453: the /v2/models routes");
    const GENERATION_MARKS: Unserved = Pending("release item 41, part 2: pin, unpin, mark-good");
    &[
        ("POST", "/v2/sessions", SESSIONS),
        ("GET", "/v2/sessions", SESSIONS),
        ("POST", "/v2/sessions/claim", SESSIONS),
        ("GET", "/v2/sessions/{id}", SESSIONS),
        ("POST", "/v2/sessions/{id}/authorize", SESSIONS),
        ("POST", "/v2/sessions/{id}/outcomes", SESSIONS),
        ("POST", "/v2/sessions/{id}/taint", SESSIONS),
        ("POST", "/v2/sessions/{id}/close", SESSIONS),
        ("POST", "/v2/approvals/{id}/signed-decide", SIGNED),
        ("GET", "/v2/approvers", SIGNED),
        ("POST", "/v2/approvers", SIGNED),
        ("POST", "/v2/approvers/{id}/revoke", SIGNED),
        ("POST", "/v2/generations/{n}/pin", GENERATION_MARKS),
        ("POST", "/v2/generations/{n}/unpin", GENERATION_MARKS),
        ("POST", "/v2/generations/{n}/mark-good", GENERATION_MARKS),
        (
            "POST",
            "/v2/secrets/load",
            NotServed(
                "the host app's key injection: macOS in v0.3, Android in v0.4 (00 §4.3; T05's \
                 host and Keystore backends, M3 and M4; T16-8; README: v0.2.0 is the Linux CLI \
                 edition)",
            ),
        ),
        ("GET", "/v2/models/providers", MODELS),
        ("GET", "/v2/models/routes", MODELS),
        ("POST", "/v2/models/probe", MODELS),
        (
            "GET",
            "/v2/events",
            NotServed("optional, M3 (v0.3); clients long-poll without it (00 §4.3)"),
        ),
    ]
};

use Principal::{Harness, Host, Kernel, Operator, Tool, Viewer};

const ALL: &[Principal] = &[Operator, Host, Harness, Tool, Kernel, Viewer];
const NOT_TOOL: &[Principal] = &[Operator, Host, Harness, Kernel, Viewer];
/// Not the viewer, which is unauthenticated and has no redactor yet (00
/// §4.3; #313 review, the coordinator's viewer decision).
const NOT_VIEWER: &[Principal] = &[Operator, Host, Harness, Tool, Kernel];
const HARNESS: &[Principal] = &[Harness];
const HOST: &[Principal] = &[Host];
const HUMAN: &[Principal] = &[Operator, Host];
const HARNESS_OPERATOR: &[Principal] = &[Harness, Operator];
const SESSION_READERS: &[Principal] = &[Harness, Operator, Host];
const APPROVAL_READERS: &[Principal] = &[Operator, Host, Harness, Viewer];
const CHANGE_READERS: &[Principal] = &[Harness, Operator, Host, Viewer];
const HUMAN_VIEWER: &[Principal] = &[Operator, Host, Viewer];

use BodyLimit as B;
use StoppedBehaviour::{Allow, Reject};

macro_rules! table {
    ($($method:tt $path:literal $who:ident $stopped:ident $body:ident;)+) => {
        /// The 00 §4.3 endpoint registry. A test compares it with the document row by row.
        pub static ENDPOINTS: &[Endpoint] = &[
            $(Endpoint::new(table!(@m $method), $path, $who, $stopped, B::$body)),+
        ];
    };
    (@m ANY) => { None };
    (@m $m:ident) => { Some(stringify!($m)) };
}

table! {
    GET    "/v2/health"                          ALL              Allow  None;
    GET    "/v2/whoami"                          ALL              Allow  None;
    GET    "/v2/posture"                         NOT_VIEWER       Allow  None;
    POST   "/v2/sessions"                        HARNESS          Reject Default;
    GET    "/v2/sessions"                        HUMAN            Allow  None;
    POST   "/v2/sessions/claim"                  HARNESS          Reject Default;
    GET    "/v2/sessions/{id}"                   SESSION_READERS  Allow  None;
    POST   "/v2/sessions/{id}/authorize"         HARNESS          Reject Default;
    POST   "/v2/sessions/{id}/outcomes"          HARNESS          Reject Default;
    POST   "/v2/sessions/{id}/taint"             HARNESS          Reject Default;
    POST   "/v2/sessions/{id}/close"             HARNESS_OPERATOR Allow  Default;
    POST   "/v2/exec"                            HARNESS_OPERATOR Reject Default;
    POST   "/v2/exec/{id}/signal"                HARNESS_OPERATOR Reject Default;
    GET    "/v2/approvals"                       APPROVAL_READERS Allow  None;
    GET    "/v2/approvals/{id}"                  APPROVAL_READERS Allow  None;
    POST   "/v2/approvals/{id}/decide"           HUMAN            Allow  Default;
    POST   "/v2/approvals/{id}/cancel"           SESSION_READERS  Allow  Default;
    // Signed approvals (F04 §3.7, T10-21): deferred to v0.4 with T16
    // (coordinator, 2026-12-06); these four rows stay as 00 §4.3 has them
    // and are not mounted in v0.2.0.
    POST   "/v2/approvals/{id}/signed-decide"    SESSION_READERS  Reject Default;
    GET    "/v2/approvers"                       HUMAN            Allow  None;
    POST   "/v2/approvers"                       HUMAN            Reject Default;
    POST   "/v2/approvers/{id}/revoke"           HUMAN            Reject Default;
    POST   "/v2/changes"                         HARNESS_OPERATOR Reject Change;
    GET    "/v2/changes"                         CHANGE_READERS   Allow  None;
    GET    "/v2/changes/{id}"                    CHANGE_READERS   Allow  None;
    POST   "/v2/changes/{id}/preview"            HARNESS_OPERATOR Reject Default;
    POST   "/v2/changes/{id}/apply"              HARNESS_OPERATOR Reject Default;
    POST   "/v2/changes/{id}/withdraw"           HARNESS_OPERATOR Reject Default;
    GET    "/v2/generations"                     NOT_TOOL         Allow  None;
    GET    "/v2/generations/{n}"                 NOT_TOOL         Allow  None;
    GET    "/v2/generations/{a}/diff/{b}"        NOT_TOOL         Allow  None;
    POST   "/v2/generations/rollback"            HUMAN            Allow  Default;
    POST   "/v2/generations/{n}/pin"             HUMAN            Reject Default;
    POST   "/v2/generations/{n}/unpin"           HUMAN            Reject Default;
    POST   "/v2/generations/{n}/mark-good"       HUMAN            Reject Default;
    GET    "/v2/harness"                         NOT_TOOL         Allow  None;
    GET    "/v2/secrets"                         HUMAN            Allow  None;
    PUT    "/v2/secrets/{name}"                  HUMAN            Allow  Secret;
    DELETE "/v2/secrets/{name}"                  HUMAN            Allow  Secret;
    POST   "/v2/secrets/load"                    HOST             Allow  Secret;
    GET    "/v2/models/providers"                CHANGE_READERS   Allow  None;
    GET    "/v2/models/routes"                   CHANGE_READERS   Allow  None;
    POST   "/v2/models/probe"                    SESSION_READERS  Reject Default;
    GET    "/v2/usage"                           CHANGE_READERS   Allow  None;
    GET    "/v2/audit"                           APPROVAL_READERS Allow  None;
    POST   "/v2/audit/export"                    HUMAN            Allow  Default;
    GET    "/v2/services"                        HUMAN_VIEWER     Allow  None;
    POST   "/v2/services/{name}/restart"         HUMAN            Reject Default;
    POST   "/v2/stop-all"                        HUMAN            Allow  Default;
    POST   "/v2/resume"                          HUMAN            Allow  Default;
    GET    "/v2/events"                          HUMAN_VIEWER     Allow  None;
    ANY    "/v1/tasks"                           HARNESS_OPERATOR Reject Default;
    ANY    "/v1/tasks/{task_id}"                 HARNESS_OPERATOR Reject Default;
    ANY    "/v1/tasks/{task_id}/capabilities"    HARNESS_OPERATOR Reject Default;
    ANY    "/v1/tasks/{task_id}/outcomes"        HARNESS_OPERATOR Reject Default;
    ANY    "/v1/tasks/{task_id}/evaluate"        HARNESS_OPERATOR Reject Default;
    ANY    "/v1/tasks/{task_id}/transition"      HARNESS_OPERATOR Reject Default;
}

/// The registered entry for `method` and `path`.
///
/// # Panics
/// When the pair is not in [`ENDPOINTS`]: registering an unlisted route is a
/// programming error that the endpoint tests catch.
#[must_use]
pub fn endpoint(method: Option<&Method>, path: &str) -> &'static Endpoint {
    ENDPOINTS
        .iter()
        .find(|e| e.path == path && e.method().as_ref() == method)
        .unwrap_or_else(|| panic!("{method:?} {path} is not in the endpoint table"))
}

/// The JSON error body of 00 §4.4.
#[must_use]
pub fn error(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
    details: Option<Value>,
) -> Response {
    let mut body = json!({"error": code, "message": message.into()});
    if let Some(details) = details {
        body["details"] = details;
    }
    (status, Json(body)).into_response()
}

/// Token bucket per caller: `rate` tokens per second up to `burst`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bucket {
    pub rate: f64,
    pub burst: f64,
}

/// T04 §4.13: 200/s with bursts of 400 per UID; the tool principal 20/s.
pub const DEFAULT_RATE: Bucket = Bucket {
    rate: 200.0,
    burst: 400.0,
};
pub const TOOL_RATE: Bucket = Bucket {
    rate: 20.0,
    burst: 40.0,
};

type Buckets = HashMap<(Principal, Option<u32>), (f64, Instant)>;

#[derive(Debug)]
pub struct RateLimiter {
    default: Bucket,
    tool: Bucket,
    buckets: Mutex<Buckets>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::with_buckets(DEFAULT_RATE, TOOL_RATE)
    }
}

impl RateLimiter {
    #[must_use]
    pub fn with_buckets(default: Bucket, tool: Bucket) -> Self {
        Self {
            default,
            tool,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Take one token for `caller` at `now`; false when the bucket is empty.
    pub fn admit_at(&self, caller: &Caller, now: Instant) -> bool {
        let bucket = if caller.principal == Tool {
            self.tool
        } else {
            self.default
        };
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (tokens, at) = buckets
            .entry((caller.principal, caller.uid))
            .or_insert((bucket.burst, now));
        let elapsed = now.saturating_duration_since(*at).as_secs_f64();
        *tokens = (*tokens + elapsed * bucket.rate).min(bucket.burst);
        *at = now.max(*at);
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Runtime inputs of the access layers.
#[derive(Debug)]
pub struct Guard {
    pub stopped: Arc<AtomicBool>,
    pub request_body_bytes: u64,
    pub change_body_bytes: u64,
    pub rate: RateLimiter,
}

impl Guard {
    #[must_use]
    pub fn new(stopped: Arc<AtomicBool>, request_body_bytes: u64, change_body_bytes: u64) -> Self {
        Self {
            stopped,
            request_body_bytes,
            change_body_bytes,
            rate: RateLimiter::default(),
        }
    }

    fn limit(&self, body: BodyLimit) -> u64 {
        match body {
            BodyLimit::Default => self.request_body_bytes,
            BodyLimit::Change => self.change_body_bytes,
            BodyLimit::Secret => SECRET_BODY_BYTES,
            BodyLimit::None => 0,
        }
    }
}

async fn api_version(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(API_VERSION_HEADER, HeaderValue::from_static("2"));
    response
}

async fn rate_limit(State(guard): State<Arc<Guard>>, request: Request, next: Next) -> Response {
    let Some(caller) = request.extensions().get::<Caller>().copied() else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "caller not identified",
            None,
        );
    };
    if guard.rate.admit_at(&caller, Instant::now()) {
        next.run(request).await
    } else {
        let mut response = error(
            StatusCode::TOO_MANY_REQUESTS,
            "limit_exceeded",
            "request rate limit exceeded",
            Some(json!({"reason": "rate"})),
        );
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        response
    }
}

async fn access(
    State((endpoint, guard)): State<(&'static Endpoint, Arc<Guard>)>,
    caller: Option<Extension<Caller>>,
    request: Request,
    next: Next,
) -> Response {
    let Some(Extension(caller)) = caller else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "caller not identified",
            None,
        );
    };
    // The row's method, whatever the handler would accept. A GET row also serves HEAD.
    if let Some(method) = endpoint.method()
        && *request.method() != method
        && !(method == Method::GET && *request.method() == Method::HEAD)
    {
        return not_found();
    }
    // The read-only listener never reaches anything but GET and HEAD.
    if caller.listener == ListenerKind::Viewer && !request.method().is_safe() {
        return error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "the read-only listener only serves GET",
            None,
        );
    }
    if !endpoint.allows(caller.principal) {
        return error(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!(
                "the {} principal may not call this endpoint",
                principal_name(caller.principal)
            ),
            None,
        );
    }
    // No redactor, no viewer, whatever the table says (coordinator,
    // 2026-12-06).
    if caller.principal == Principal::Viewer && !endpoint.viewer_redacted() {
        return error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "this endpoint has no view for the viewer principal",
            None,
        );
    }
    // Every GET and HEAD stays available during a stop, including on any-method routes.
    if endpoint.when_stopped == Reject
        && !matches!(*request.method(), Method::GET | Method::HEAD)
        && guard.stopped.load(Ordering::SeqCst)
    {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "stopped",
            "the system is in emergency stop; resume it first",
            None,
        );
    }
    let limit = guard.limit(endpoint.body_limit);
    let too_large = || {
        error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("the request body exceeds {limit} bytes"),
            Some(json!({"reason": "body_too_large", "limit_bytes": limit})),
        )
    };
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit) {
        return too_large();
    }
    let (parts, body) = request.into_parts();
    let limited = http_body_util::Limited::new(body, usize::try_from(limit).unwrap_or(usize::MAX));
    let bytes = match limited.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e)
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some() =>
        {
            return too_large();
        }
        Err(_) => {
            return error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "the request body could not be read",
                None,
            );
        }
    };
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

fn principal_name(principal: Principal) -> String {
    serde_json::to_value(principal)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn not_found() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "not_found",
        "no endpoint for this method and path",
        None,
    )
}

/// Build the control router from table entries and their handlers.
///
/// # Panics
/// When an entry is not one of [`ENDPOINTS`] (a programming error).
pub fn router<S>(
    entries: Vec<(&'static Endpoint, MethodRouter<S>)>,
    identifier: Arc<Identifier>,
    guard: &Arc<Guard>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let mut router = Router::new();
    for (endpoint, method_router) in entries {
        // Only the registry's own entries: a look-alike built elsewhere is refused.
        assert!(
            ENDPOINTS.iter().any(|e| std::ptr::eq(e, endpoint)),
            "{} is not an entry of the endpoint table",
            endpoint.path
        );
        router = router.route(
            endpoint.path,
            method_router.layer(middleware::from_fn_with_state(
                (endpoint, Arc::clone(guard)),
                access,
            )),
        );
    }
    router
        .fallback(|| async { not_found() })
        .method_not_allowed_fallback(|| async { not_found() })
        // `access` enforces each row's own limit; axum's 2 MiB default must not cut in first.
        .layer(axum::extract::DefaultBodyLimit::disable())
        .layer(middleware::from_fn_with_state(
            Arc::clone(guard),
            rate_limit,
        ))
        .layer(middleware::from_fn_with_state(identifier, identify_caller))
        .layer(middleware::from_fn(api_version))
}

/// `GET /v2/whoami` (T04 §4.5).
#[allow(clippy::unused_async)] // axum handlers are async functions
pub async fn whoami(Extension(caller): Extension<Caller>) -> Json<Value> {
    Json(json!({
        "principal": caller.principal,
        "uid": caller.uid,
        "listener": caller.listener.as_str(),
    }))
}
