//! Refusals of the gateway pipeline (T05 §4.6.3). Once the provider family
//! is known the body takes that family's error shape, so LISA's SDK handles
//! it as its own (T05 §4.9, T05-11); before that, the general shape of
//! 00 §4.4.

use serde_json::{Value, json};

use crate::registry::Family;

/// Why the gateway answers a request itself instead of forwarding it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    /// The error code of 00 §4.4.
    pub code: &'static str,
    pub message: String,
    /// `details.reason`, when the code alone does not say what to fix.
    pub reason: Option<&'static str>,
    /// More `details` members (a budget's scope, limit and use, §4.8.3).
    pub details: Option<serde_json::Map<String, Value>>,
    /// Seconds until a retry can succeed (`retry-after`), for a budget
    /// that resets.
    pub retry_after: Option<u64>,
}

impl Refusal {
    #[must_use]
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            reason: None,
            details: None,
            retry_after: None,
        }
    }

    #[must_use]
    pub fn with_reason(mut self, reason: &'static str) -> Self {
        self.reason = Some(reason);
        self
    }

    pub(crate) fn bad_request(reason: &'static str, message: impl Into<String>) -> Self {
        Self::new(400, "bad_request", message).with_reason(reason)
    }

    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, "not_found", message)
    }

    pub(crate) fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(401, "principal_unknown", message)
    }

    #[must_use]
    pub fn with_details(mut self, details: serde_json::Map<String, Value>) -> Self {
        self.details = Some(details);
        self
    }

    #[must_use]
    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.retry_after = Some(seconds);
        self
    }

    /// The body in `family`'s error shape (T05 §4.9): the message starts
    /// with `[andromeda:<code>]`, and the 00 shape rides along as
    /// `andromeda`. Without a family, the 00 shape alone.
    #[must_use]
    pub fn body_for(&self, family: Option<Family>) -> Value {
        let Some(family) = family else {
            return self.body();
        };
        let message = format!("[andromeda:{}] {}", self.code, self.message);
        let (anthropic, openai, gemini) = self.kinds();
        let ours = self.body();
        match family {
            Family::Anthropic => json!({
                "type": "error",
                "error": {"type": anthropic, "message": message},
                "andromeda": ours,
            }),
            Family::Openai => json!({
                "error": {"message": message, "type": openai, "param": null, "code": self.code},
                "andromeda": ours,
            }),
            Family::Gemini => json!({
                "error": {"code": self.status, "message": message, "status": gemini},
                "andromeda": ours,
            }),
        }
    }

    /// The error type each family's SDK knows this by (T05 §4.9 table).
    fn kinds(&self) -> (&'static str, &'static str, &'static str) {
        match (self.code, self.status) {
            ("budget_exhausted", _) => (
                "rate_limit_error",
                "insufficient_quota",
                "RESOURCE_EXHAUSTED",
            ),
            ("stopped" | "gateway_busy", _) => (
                if self.code == "stopped" {
                    "api_error"
                } else {
                    "overloaded_error"
                },
                "server_error",
                "UNAVAILABLE",
            ),
            ("secret_missing", _) => (
                "invalid_request_error",
                "invalid_request_error",
                "FAILED_PRECONDITION",
            ),
            ("principal_unknown", _) | ("upstream_auth_failed", 401) => (
                "authentication_error",
                "invalid_request_error",
                "UNAUTHENTICATED",
            ),
            ("forbidden" | "upstream_auth_failed", _) => (
                "permission_error",
                "invalid_request_error",
                "PERMISSION_DENIED",
            ),
            ("not_found" | "provider_unknown", _) => {
                ("not_found_error", "invalid_request_error", "NOT_FOUND")
            }
            ("upstream_unavailable", _) => ("api_error", "server_error", "UNAVAILABLE"),
            ("upstream_timeout", _) => ("api_error", "server_error", "DEADLINE_EXCEEDED"),
            // A provider's own error, its body withheld: by its status.
            ("upstream_error", 429) => (
                "rate_limit_error",
                "rate_limit_exceeded",
                "RESOURCE_EXHAUSTED",
            ),
            ("bad_request", _) | ("upstream_error", 400..=499) => (
                "invalid_request_error",
                "invalid_request_error",
                "INVALID_ARGUMENT",
            ),
            _ => ("api_error", "server_error", "INTERNAL"),
        }
    }

    /// `x-should-retry` (T05 §4.9): `false` for what a retry cannot fix;
    /// `None` (no header) where the SDK may back off and retry.
    #[must_use]
    pub fn should_retry(&self) -> Option<bool> {
        match self.code {
            "gateway_busy" | "upstream_unavailable" | "upstream_timeout" | "upstream_error" => None,
            _ => Some(false),
        }
    }

    /// `{"error":…,"message":…[,"details":{"reason":…,…}]}`.
    #[must_use]
    pub fn body(&self) -> Value {
        let mut body = json!({"error": self.code, "message": self.message});
        let mut details = self.details.clone().unwrap_or_default();
        if let Some(reason) = self.reason {
            details.insert("reason".to_owned(), json!(reason));
        }
        if !details.is_empty() {
            body["details"] = Value::Object(details);
        }
        body
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt as _;

    use super::*;
    use crate::proxy::refusal_response;

    /// T05 §4.9: each code in each family's shape, with its SDK's error
    /// type and the 00 shape alongside.
    #[test]
    fn refusals_take_each_family_shape() {
        for (refusal, anthropic, openai, gemini) in [
            (
                Refusal::new(429, "budget_exhausted", "m"),
                "rate_limit_error",
                "insufficient_quota",
                "RESOURCE_EXHAUSTED",
            ),
            (
                Refusal::new(503, "stopped", "m"),
                "api_error",
                "server_error",
                "UNAVAILABLE",
            ),
            (
                Refusal::new(422, "secret_missing", "m"),
                "invalid_request_error",
                "invalid_request_error",
                "FAILED_PRECONDITION",
            ),
            (
                Refusal::new(401, "principal_unknown", "m"),
                "authentication_error",
                "invalid_request_error",
                "UNAUTHENTICATED",
            ),
            (
                Refusal::new(403, "forbidden", "m"),
                "permission_error",
                "invalid_request_error",
                "PERMISSION_DENIED",
            ),
            (
                Refusal::new(400, "bad_request", "m"),
                "invalid_request_error",
                "invalid_request_error",
                "INVALID_ARGUMENT",
            ),
            (
                Refusal::new(422, "provider_unknown", "m"),
                "not_found_error",
                "invalid_request_error",
                "NOT_FOUND",
            ),
            (
                Refusal::new(503, "gateway_busy", "m"),
                "overloaded_error",
                "server_error",
                "UNAVAILABLE",
            ),
            (
                Refusal::new(504, "upstream_timeout", "m"),
                "api_error",
                "server_error",
                "DEADLINE_EXCEEDED",
            ),
            (
                Refusal::new(401, "upstream_auth_failed", "m"),
                "authentication_error",
                "invalid_request_error",
                "UNAUTHENTICATED",
            ),
            (
                Refusal::new(403, "upstream_auth_failed", "m"),
                "permission_error",
                "invalid_request_error",
                "PERMISSION_DENIED",
            ),
            (
                Refusal::new(500, "internal_error", "m"),
                "api_error",
                "server_error",
                "INTERNAL",
            ),
        ] {
            let ours = refusal.body();
            let message = format!("[andromeda:{}] m", refusal.code);
            assert_eq!(
                refusal.body_for(Some(Family::Anthropic)),
                json!({"type": "error", "error": {"type": anthropic, "message": message}, "andromeda": ours})
            );
            assert_eq!(
                refusal.body_for(Some(Family::Openai)),
                json!({"error": {"message": message, "type": openai, "param": null, "code": refusal.code}, "andromeda": ours})
            );
            assert_eq!(
                refusal.body_for(Some(Family::Gemini)),
                json!({"error": {"code": refusal.status, "message": message, "status": gemini}, "andromeda": ours})
            );
            assert_eq!(refusal.body_for(None), ours);
        }
    }

    /// T05 §4.9: `x-andromeda-error` always; `x-should-retry: false` except
    /// where the SDK may back off; `retry-after` for a budget.
    #[tokio::test]
    async fn refusal_headers_tell_the_sdk_whether_to_retry() {
        for (refusal, retry) in [
            (
                Refusal::new(429, "budget_exhausted", "m").with_retry_after(30),
                Some("false"),
            ),
            (Refusal::new(503, "gateway_busy", "m"), None),
            (Refusal::new(502, "upstream_unavailable", "m"), None),
            (Refusal::new(504, "upstream_timeout", "m"), None),
            (Refusal::new(403, "forbidden", "m"), Some("false")),
        ] {
            let response = refusal_response(&refusal, Some(Family::Openai));
            let header = |name: &str| {
                response
                    .headers()
                    .get(name)
                    .map(|value| value.to_str().unwrap().to_owned())
            };
            assert_eq!(header("x-andromeda-error").as_deref(), Some(refusal.code));
            assert_eq!(
                header("x-should-retry").as_deref(),
                retry,
                "{}",
                refusal.code
            );
            assert_eq!(
                header("retry-after"),
                refusal.retry_after.map(|seconds| seconds.to_string())
            );
            assert_eq!(response.status().as_u16(), refusal.status);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["andromeda"]["error"], refusal.code);
        }
    }
}
