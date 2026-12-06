//! Usage extraction, estimation and cost (T05 §4.8.1, T05-9).
//!
//! [`UsageTap`] is the [`Tap`] the forwarder gives every response: it reads
//! usage from the frames on their way to the client (server-sent events of
//! any of the three families, or a whole JSON body), falls back to a
//! conservative estimate, prices the result, and hands one [`Metered`] to
//! its sink when the response ends. T05-10 records it in the ledger.

mod parse;

use andromeda_core::Usage;
use serde::Deserialize;

pub use parse::{Extractor, Found};

use crate::registry::{Family, PriceRow, Pricing};
use crate::upstream::{Outcome, Tap, TapRequest};

/// Output tokens assumed when a request names no limit (T05 §4.8.1).
pub const DEFAULT_MAX_OUTPUT: u64 = 4096;

/// Where the token counts came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The usage events of a streamed answer.
    Stream,
    /// The usage object of a whole answer.
    Body,
    /// No usage was found: the conservative estimate.
    Estimated,
    /// The provider answered with an error status: no tokens are charged
    /// (T05 §4.8.1 现状).
    ErrorStatus,
    /// Nothing reached the provider.
    NotSent,
}

/// The four token classes, normalized (T05 §4.8.1 table).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tokens {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
}

/// What is known about a request before it is sent, for the estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestFacts {
    pub family: Family,
    /// `count_tokens`, model lists: no `requests`, no tokens (T05 §4.6.4).
    pub auxiliary: bool,
    pub body_bytes: usize,
    /// The request's own output limit per answer, if it names one.
    pub max_output: Option<u64>,
    /// How many answers it asks for (`OpenAI`'s `n`, Gemini's
    /// `candidateCount`; at least 1).
    pub choices: u64,
}

impl RequestFacts {
    /// The facts of the request body the forwarder sends.
    #[must_use]
    pub fn read(family: Family, auxiliary: bool, body: &[u8]) -> Self {
        let (max_output, choices) = limits(family, body);
        Self {
            family,
            auxiliary,
            body_bytes: body.len(),
            max_output,
            choices,
        }
    }

    /// The conservative estimate (T05 §4.8.1): ⌈body bytes / 3⌉ in; out,
    /// the request's limit (or 4096) for each answer it asks for.
    #[must_use]
    pub fn estimate(&self) -> Tokens {
        Tokens {
            input: (self.body_bytes as u64).div_ceil(3),
            output: self
                .max_output
                .unwrap_or(DEFAULT_MAX_OUTPUT)
                .saturating_mul(self.choices.max(1)),
            ..Tokens::default()
        }
    }

    /// The counts of a stream cut before its final usage: the input side
    /// as the provider reported it (or the estimate, if it reported none),
    /// the output side never less than the estimate.
    #[must_use]
    pub fn complete(&self, partial: Tokens) -> Tokens {
        let estimate = self.estimate();
        let reported_input = partial
            .input
            .saturating_add(partial.cache_read)
            .saturating_add(partial.cache_write);
        Tokens {
            output: partial.output.max(estimate.output),
            ..if reported_input == 0 {
                estimate
            } else {
                partial
            }
        }
    }
}

/// The output limit a request body names — `max_tokens` (Anthropic),
/// `max_completion_tokens` or `max_tokens` (`OpenAI`),
/// `generationConfig.maxOutputTokens` (Gemini) — and how many answers it
/// asks for.
fn limits(family: Family, body: &[u8]) -> (Option<u64>, u64) {
    #[derive(Deserialize)]
    struct Generation {
        #[serde(rename = "maxOutputTokens")]
        max_output_tokens: Option<u64>,
        #[serde(rename = "candidateCount")]
        candidate_count: Option<u64>,
    }
    #[derive(Deserialize)]
    struct Limits {
        max_tokens: Option<u64>,
        max_completion_tokens: Option<u64>,
        n: Option<u64>,
        #[serde(rename = "generationConfig")]
        generation_config: Option<Generation>,
    }
    let Ok(limits) = serde_json::from_slice::<Limits>(body) else {
        return (None, 1);
    };
    let (max_output, choices) = match family {
        Family::Anthropic => (limits.max_tokens, None),
        Family::Openai => (limits.max_completion_tokens.or(limits.max_tokens), limits.n),
        Family::Gemini => limits
            .generation_config
            .map_or((None, None), |g| (g.max_output_tokens, g.candidate_count)),
    };
    (max_output, choices.unwrap_or(1).max(1))
}

/// One response, metered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metered {
    /// The T01 usage to charge: `requests`, `tokens_in`, `tokens_out`,
    /// `cost_usd_micros`; every other dimension is 0.
    pub usage: Usage,
    pub tokens: Tokens,
    pub source: Source,
    pub outcome: Outcome,
    /// The provider's status, when a response head arrived.
    pub status: Option<u16>,
}

impl Metered {
    /// Whether the ledger records it (T05 §4.8.3): not when nothing was sent.
    #[must_use]
    pub fn chargeable(&self) -> bool {
        self.source != Source::NotSent
    }
}

/// Where a finished [`UsageTap`] delivers its [`Metered`].
pub type Sink = Box<dyn FnOnce(Metered) + Send + Sync>;

/// The usage tap of one response.
pub struct UsageTap {
    facts: RequestFacts,
    /// The price row, when pricing is enabled and the model has one.
    price: Option<PriceRow>,
    status: Option<u16>,
    extractor: Extractor,
    sink: Option<Sink>,
}

impl UsageTap {
    /// The tap of `request`, priced from `pricing` when it is enabled and
    /// has a row for the provider and model (T05 §4.8.1).
    #[must_use]
    pub fn for_request(request: &TapRequest<'_>, pricing: &Pricing, sink: Sink) -> Self {
        let price = pricing
            .enabled
            .then(|| {
                request
                    .model
                    .and_then(|model| pricing.price_for(&request.provider.id, model))
            })
            .flatten()
            .cloned();
        Self::new(request.facts, price, sink)
    }

    #[must_use]
    pub fn new(facts: RequestFacts, price: Option<PriceRow>, sink: Sink) -> Self {
        Self {
            facts,
            price,
            status: None,
            extractor: Extractor::new(facts.family),
            sink: Some(sink),
        }
    }

    fn metered(&mut self, outcome: Outcome) -> Metered {
        let (tokens, source) = if outcome == Outcome::NotSent {
            (Tokens::default(), Source::NotSent)
        } else if self.status.is_some_and(|status| status >= 300) {
            (Tokens::default(), Source::ErrorStatus)
        } else {
            match self.extractor.finish() {
                Some(found) if found.complete => (found.tokens, found.source),
                Some(partial) => (self.facts.complete(partial.tokens), Source::Estimated),
                None => (self.facts.estimate(), Source::Estimated),
            }
        };
        let charged = source != Source::NotSent && !self.facts.auxiliary;
        let mut usage = Usage::default();
        if charged {
            usage.requests = 1;
            usage.tokens_in = tokens
                .input
                .saturating_add(tokens.cache_read)
                .saturating_add(tokens.cache_write);
            usage.tokens_out = tokens.output;
            if let Some(price) = &self.price {
                usage.cost_usd_micros = price.cost_usd_micros(
                    tokens.input,
                    tokens.output,
                    tokens.cache_read,
                    tokens.cache_write,
                );
            }
        }
        Metered {
            usage,
            tokens,
            source,
            outcome,
            status: self.status,
        }
    }
}

impl Tap for UsageTap {
    fn status(&mut self, status: u16) {
        self.status = Some(status);
    }

    fn observe(&mut self, frame: &[u8]) {
        self.extractor.feed(frame);
    }

    fn finish(&mut self, outcome: Outcome) {
        let metered = self.metered(outcome);
        if let Some(sink) = self.sink.take() {
            sink(metered);
        }
    }
}

#[cfg(test)]
mod tests;
