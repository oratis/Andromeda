//! Refusals of the gateway pipeline (T05 §4.6.3). Once the provider family
//! is known the body takes that family's error shape, so LISA's SDK handles
//! it as its own (T05 §4.9, T05-11); before that, the general shape of
//! 00 §4.4.

use serde_json::{Value, json};

use crate::registry::Family;

/// Every code the gateway answers with (T05 §4.9); a test checks that each
/// has its row in the table and that the crate uses no other.
pub const CODES: [&str; 15] = [
    "bad_request",
    "budget_exhausted",
    "forbidden",
    "gateway_busy",
    "internal_error",
    "not_found",
    "principal_unknown",
    "provider_unknown",
    "secret_missing",
    "stopped",
    "storage_unavailable",
    "upstream_auth_failed",
    "upstream_error",
    "upstream_timeout",
    "upstream_unavailable",
];

/// The longest message a refusal carries (#207 review): a client-chosen
/// model name cannot blow an answer up.
pub const MESSAGE_BYTES: usize = 1024;

const INTERNAL: (&str, &str, &str) = ("api_error", "server_error", "INTERNAL");

/// `message` cut to [`MESSAGE_BYTES`] on a character boundary.
fn bounded(message: &str) -> String {
    if message.len() <= MESSAGE_BYTES {
        return message.to_owned();
    }
    let mut end = MESSAGE_BYTES;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &message[..end])
}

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
        // The message once, in the family's own field (#207 review); the
        // `andromeda` member keeps the code and details.
        let message = format!("[andromeda:{}] {}", self.code, bounded(&self.message));
        let (anthropic, openai, gemini) = self.kinds().unwrap_or(INTERNAL);
        let mut ours = self.body();
        if let Some(object) = ours.as_object_mut() {
            object.remove("message");
        }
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

    /// The error type each family's SDK knows this by (T05 §4.9 table);
    /// `None` for a code the table does not have, which a test forbids.
    fn kinds(&self) -> Option<(&'static str, &'static str, &'static str)> {
        Some(match (self.code, self.status) {
            ("budget_exhausted", _) => (
                "rate_limit_error",
                "insufficient_quota",
                "RESOURCE_EXHAUSTED",
            ),
            // A provider's own 503 or 529, its body withheld: overloaded.
            ("gateway_busy", _) | ("upstream_error", 503 | 529) => {
                ("overloaded_error", "server_error", "UNAVAILABLE")
            }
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
            ("stopped" | "storage_unavailable" | "upstream_unavailable", _) => {
                ("api_error", "server_error", "UNAVAILABLE")
            }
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
            ("internal_error" | "upstream_error", _) => INTERNAL,
            _ => return None,
        })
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
        let mut body = json!({"error": self.code, "message": bounded(&self.message)});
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
    use crate::golden::assert_golden;
    use crate::proxy::refusal_response;

    /// One refusal of each code, with the status it is answered with, and
    /// `upstream_error` at each status class it maps by.
    fn samples() -> Vec<Refusal> {
        let status = |code: &str| match code {
            "bad_request" => 400,
            "principal_unknown" | "upstream_auth_failed" => 401,
            "forbidden" => 403,
            "not_found" => 404,
            "provider_unknown" | "secret_missing" => 422,
            "budget_exhausted" => 429,
            "upstream_unavailable" => 502,
            "gateway_busy" | "stopped" | "storage_unavailable" => 503,
            "upstream_timeout" => 504,
            _ => 500,
        };
        let mut samples: Vec<Refusal> = CODES
            .iter()
            .map(|code| Refusal::new(status(code), code, "a message"))
            .collect();
        for status in [403, 404, 429, 503, 529] {
            let code = if status == 403 {
                "upstream_auth_failed"
            } else {
                "upstream_error"
            };
            samples.push(Refusal::new(status, code, "a message"));
        }
        samples
    }

    /// T05 §4.9 (#207 review): every code in every family's shape, with
    /// its headers, locked in a golden file.
    #[tokio::test]
    async fn refusals_in_each_family_shape_are_golden() {
        let mut golden = serde_json::Map::new();
        for refusal in samples() {
            let mut shapes = serde_json::Map::new();
            for (name, family) in [
                ("anthropic", Some(Family::Anthropic)),
                ("openai", Some(Family::Openai)),
                ("gemini", Some(Family::Gemini)),
                ("none", None),
            ] {
                let response = refusal_response(&refusal, family);
                let headers: serde_json::Map<String, Value> =
                    ["x-andromeda-error", "x-should-retry"]
                        .into_iter()
                        .filter_map(|name| {
                            response
                                .headers()
                                .get(name)
                                .map(|value| (name.to_owned(), json!(value.to_str().unwrap())))
                        })
                        .collect();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body: Value = serde_json::from_slice(&body).unwrap();
                shapes.insert(name.to_owned(), json!({"headers": headers, "body": body}));
            }
            golden.insert(
                format!("{} {}", refusal.code, refusal.status),
                Value::Object(shapes),
            );
        }
        assert_golden("refusals", &golden);
    }

    /// #207 review: every code has its own row in the table, so a new or
    /// misspelled one cannot fall to `INTERNAL` unnoticed; and the crate
    /// answers with no code outside [`CODES`].
    #[test]
    fn every_code_is_in_the_table_and_no_other_is_used() {
        for refusal in samples() {
            assert!(refusal.kinds().is_some(), "{} has no row", refusal.code);
        }
        assert!(Refusal::new(500, "made_up", "m").kinds().is_none());
        let mut used = std::collections::BTreeSet::new();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut directories = vec![root];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    directories.push(path);
                    continue;
                }
                if path.extension().is_none_or(|extension| extension != "rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                // Built here, so this test's own source does not match.
                let needle = ["Refusal", "::new("].concat();
                for (at, _) in text.match_indices(needle.as_str()) {
                    // The code is the second argument; only a literal one
                    // is read (a variable's codes are checked above).
                    let rest = &text[at + needle.len()..];
                    let after = rest[rest.find(',').unwrap() + 1..].trim_start();
                    if let Some(literal) = after.strip_prefix('"') {
                        used.insert(literal[..literal.find('"').unwrap()].to_owned());
                    }
                }
            }
        }
        used.remove("made_up");
        for code in &used {
            assert!(CODES.contains(&code.as_str()), "{code} is not in CODES");
        }
    }

    /// #207 review: a message is bounded, and stored once.
    #[test]
    fn a_message_is_bounded_and_stored_once() {
        let long = format!("model \"{}\" is not allowed", "x".repeat(16 * 1024));
        let refusal = Refusal::new(403, "forbidden", long);
        for family in [Family::Anthropic, Family::Openai, Family::Gemini] {
            let body = refusal.body_for(Some(family)).to_string();
            assert!(body.len() < MESSAGE_BYTES + 512, "{}", body.len());
            assert!(body.contains("xxxx"));
            assert!(
                refusal.body_for(Some(family))["andromeda"]
                    .get("message")
                    .is_none()
            );
        }
        assert!(refusal.body().to_string().len() < MESSAGE_BYTES + 256);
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
            (Refusal::new(429, "upstream_error", "m"), None),
            (Refusal::new(503, "stopped", "m"), Some("false")),
            (Refusal::new(422, "secret_missing", "m"), Some("false")),
            (
                Refusal::new(401, "upstream_auth_failed", "m"),
                Some("false"),
            ),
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
        }
    }
}
