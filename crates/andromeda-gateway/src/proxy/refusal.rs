//! Refusals of the gateway pipeline (T05 §4.6.3), in the general error
//! shape of 00 §4.4. Provider-shaped error bodies replace these with T05-11.

use serde_json::{Value, json};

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
