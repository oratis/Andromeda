//! Protocol families and their path whitelists (T05 §4.6.4).
//!
//! The gateway is a credential-injecting reverse proxy, not a translator: a
//! provider speaks one of three native protocols. Each family has a fixed set
//! of reachable routes; everything else an upstream API offers (files, batch,
//! fine-tuning, billing) is unreachable, so a key can only be used to call
//! models. A provider's `paths` may only narrow its family's set.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Anthropic,
    Openai,
    Gemini,
}

impl Family {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::Gemini => "gemini",
        }
    }

    /// Every route the family allows, as `"<METHOD> <path template>"`.
    /// `{model}` stands for one path segment of `[A-Za-z0-9._-]`, ≤ 128 bytes.
    #[must_use]
    pub fn routes(self) -> &'static [&'static str] {
        match self {
            Self::Anthropic => &[
                "POST /v1/messages",
                "POST /v1/messages/count_tokens",
                "GET /v1/models",
                "GET /v1/models/{model}",
            ],
            Self::Openai => &[
                "POST /chat/completions",
                "GET /models",
                "GET /models/{model}",
            ],
            Self::Gemini => &[
                "POST /v1beta/models/{model}:generateContent",
                "POST /v1beta/models/{model}:streamGenerateContent",
                "POST /v1beta/models/{model}:countTokens",
                "GET /v1beta/models",
                "GET /v1beta/models/{model}",
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T05 §4.6.4, row by row. Changing a route changes what a key can do.
    #[test]
    fn the_route_whitelists_are_locked() {
        assert_eq!(
            Family::Anthropic.routes(),
            [
                "POST /v1/messages",
                "POST /v1/messages/count_tokens",
                "GET /v1/models",
                "GET /v1/models/{model}"
            ]
        );
        assert_eq!(
            Family::Openai.routes(),
            [
                "POST /chat/completions",
                "GET /models",
                "GET /models/{model}"
            ]
        );
        assert_eq!(
            Family::Gemini.routes(),
            [
                "POST /v1beta/models/{model}:generateContent",
                "POST /v1beta/models/{model}:streamGenerateContent",
                "POST /v1beta/models/{model}:countTokens",
                "GET /v1beta/models",
                "GET /v1beta/models/{model}"
            ]
        );
        for family in [Family::Anthropic, Family::Openai, Family::Gemini] {
            for route in family.routes() {
                assert!(
                    !route.contains("files") && !route.contains("batch") && !route.contains("fine"),
                    "{route}"
                );
            }
        }
    }
}
