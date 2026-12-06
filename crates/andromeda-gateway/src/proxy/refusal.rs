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
}

impl Refusal {
    #[must_use]
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            reason: None,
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

    /// `{"error":…,"message":…[,"details":{"reason":…}]}`.
    #[must_use]
    pub fn body(&self) -> Value {
        let mut body = json!({"error": self.code, "message": self.message});
        if let Some(reason) = self.reason {
            body["details"] = json!({"reason": reason});
        }
        body
    }
}
