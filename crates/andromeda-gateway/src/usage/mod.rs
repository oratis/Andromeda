//! Usage extraction, estimation and cost (T05 §4.8.1, T05-9).
//!
//! [`UsageTap`] is the [`Tap`] the forwarder gives every response: it reads
//! usage from the frames on their way to the client (server-sent events of
//! any of the three families, or a whole JSON body), falls back to a
//! conservative estimate, prices the result, and hands one [`Metered`] to
//! its sink when the response ends. T05-10 records it in the ledger.

mod parse;

use andromeda_core::Usage;

pub use parse::{Extractor, Found};

use crate::proxy::body::Prepared;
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
    /// A 200 stream whose first event was an error (Anthropic's
    /// `overloaded_error`, say): nothing was generated, as for an error
    /// status. An error after other events is a cut stream instead.
    ErrorEvent,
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
    /// The facts of the request the forwarder sends: its body's size and
    /// the limits G7 read from it.
    #[must_use]
    pub fn of(prepared: &Prepared, auxiliary: bool) -> Self {
        Self {
            family: prepared.family,
            auxiliary,
            body_bytes: prepared.body.len(),
            max_output: prepared.limits.max_output,
            choices: prepared.limits.choices,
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
    /// What the audit records about the exchange (T05 §4.10).
    pub exchange: Exchange,
}

/// What the audit records about one exchange (T05 §4.10).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exchange {
    /// The gateway's status and error code, when it answered instead of
    /// the provider.
    pub gateway_status: Option<u16>,
    pub error: Option<&'static str>,
    /// Its `details.reason`.
    pub reason: Option<&'static str>,
    /// Response body bytes from the provider that the tap saw.
    pub response_bytes: u64,
    /// From the tap's making (just before sending) to the response head.
    pub first_byte_ms: Option<u64>,
    pub total_ms: u64,
    /// Whether the model had a price (else the audit's cost is `null`).
    pub priced: bool,
    /// The provider's own request id (`request-id`, `x-request-id`):
    /// visible ASCII, at most 128 bytes, else left out.
    pub upstream_request_id: Option<String>,
}

/// Response headers that carry a provider's request id.
const REQUEST_ID_HEADERS: [&str; 2] = ["request-id", "x-request-id"];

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
    started: std::time::Instant,
    exchange: Exchange,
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
            extractor: Extractor::new(facts.family, facts.choices),
            sink: Some(sink),
            started: std::time::Instant::now(),
            exchange: Exchange::default(),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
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
        let mut exchange = std::mem::take(&mut self.exchange);
        exchange.total_ms = self.elapsed_ms();
        exchange.priced = self.price.is_some();
        Metered {
            usage,
            tokens,
            source,
            outcome,
            status: self.status,
            exchange,
        }
    }
}

impl Tap for UsageTap {
    fn status(&mut self, status: u16) {
        self.status = Some(status);
        self.exchange.first_byte_ms = Some(self.elapsed_ms());
    }

    fn headers(&mut self, headers: &http::HeaderMap) {
        self.exchange.upstream_request_id = REQUEST_ID_HEADERS
            .iter()
            .find_map(|name| headers.get(*name))
            .and_then(|value| value.to_str().ok())
            .filter(|id| {
                !id.is_empty() && id.len() <= 128 && id.bytes().all(|byte| byte.is_ascii_graphic())
            })
            .map(str::to_owned);
    }

    fn refused(&mut self, status: u16, code: &'static str, reason: Option<&'static str>) {
        self.exchange.gateway_status = Some(status);
        self.exchange.error = Some(code);
        self.exchange.reason = reason;
    }

    fn observe(&mut self, frame: &[u8]) {
        self.exchange.response_bytes = self
            .exchange
            .response_bytes
            .saturating_add(frame.len() as u64);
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
