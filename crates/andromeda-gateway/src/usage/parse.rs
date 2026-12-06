//! Reading usage out of a response as it streams by (T05 §4.8.1).
//!
//! A response is either server-sent events (`data:` lines, as streamed
//! answers are) or one JSON document (whole answers; Gemini's
//! `streamGenerateContent` without `alt=sse` is a JSON array). Which one is
//! decided by the first byte that is not white space. Events are cut at
//! line boundaries whatever the frame boundaries are; one event may hold at
//! most 1 MiB and a whole body 16 MiB, past which that event or body is
//! skipped (the bytes still reach the client) and the estimate applies if
//! nothing else is found.
//!
//! A stream's usage is final only once the event that ends it has been
//! read: Anthropic's `message_delta`, `OpenAI`'s usage chunk, Gemini's chunk
//! with a `finishReason`. Counts read before that (Anthropic's
//! `message_start`, Gemini's running counts) are [`Found::complete`]
//! `false`, and the caller estimates the output side rather than charge a
//! stream cut short (by the client, say) for the little it had said.

use serde_json::Value;

use super::{Source, Tokens};
use crate::registry::Family;

/// Largest event (or line) the reader keeps.
pub const EVENT_BYTES: usize = 1024 * 1024;
/// Largest whole body the reader keeps.
pub const BODY_BYTES: usize = 16 * 1024 * 1024;

enum Mode {
    /// Only white space so far.
    Undecided,
    Events,
    Body,
}

/// The usage reader of one response.
pub struct Extractor {
    family: Family,
    mode: Mode,
    /// The current, unfinished line.
    line: Vec<u8>,
    line_too_long: bool,
    /// The current event's `event:` name and `data:` lines.
    event: Option<String>,
    data: Vec<u8>,
    event_too_long: bool,
    /// The whole body so far; `None` once it is too long to keep.
    body: Option<Vec<u8>>,
    /// What the events said so far.
    stream: Option<Tokens>,
    /// Whether the event that ends the stream was read.
    stream_final: bool,
}

/// The usage a response reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub tokens: Tokens,
    pub source: Source,
    /// `false` for a stream that ended before its final usage: the counts
    /// are those of the part that was read.
    pub complete: bool,
}

impl Extractor {
    #[must_use]
    pub fn new(family: Family) -> Self {
        Self {
            family,
            mode: Mode::Undecided,
            line: Vec::new(),
            line_too_long: false,
            event: None,
            data: Vec::new(),
            event_too_long: false,
            body: Some(Vec::new()),
            stream: None,
            stream_final: false,
        }
    }

    /// Reads one frame of the response.
    pub fn feed(&mut self, frame: &[u8]) {
        let mut frame = frame;
        if matches!(self.mode, Mode::Undecided) {
            let Some(start) = frame.iter().position(|byte| !byte.is_ascii_whitespace()) else {
                return;
            };
            frame = &frame[start..];
            self.mode = if matches!(frame[0], b'{' | b'[') {
                Mode::Body
            } else {
                Mode::Events
            };
        }
        match self.mode {
            Mode::Undecided => {}
            Mode::Body => {
                if let Some(body) = &mut self.body {
                    if body.len() + frame.len() > BODY_BYTES {
                        self.body = None;
                    } else {
                        body.extend_from_slice(frame);
                    }
                }
            }
            Mode::Events => {
                for piece in frame.split_inclusive(|byte| *byte == b'\n') {
                    let ends = piece.ends_with(b"\n");
                    if self.line_too_long || self.line.len() + piece.len() > EVENT_BYTES {
                        // Too long a line: skip it, and its event.
                        self.line_too_long = true;
                        self.event_too_long = true;
                        self.line.clear();
                    } else {
                        self.line.extend_from_slice(piece);
                    }
                    if ends {
                        let line = std::mem::take(&mut self.line);
                        if !std::mem::replace(&mut self.line_too_long, false) {
                            self.line(&line);
                        }
                    }
                }
            }
        }
    }

    /// One complete line of an event stream.
    fn line(&mut self, line: &[u8]) {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            self.dispatch();
        } else if let Some(name) = line.strip_prefix(b"event:") {
            self.event = Some(String::from_utf8_lossy(name).trim().to_owned());
        } else if let Some(data) = line.strip_prefix(b"data:") {
            let data = data.strip_prefix(b" ").unwrap_or(data);
            if self.data.len() + data.len() + 1 > EVENT_BYTES {
                self.event_too_long = true;
                self.data.clear();
            } else if !self.event_too_long {
                if !self.data.is_empty() {
                    self.data.push(b'\n');
                }
                self.data.extend_from_slice(data);
            }
        }
        // Comments (`:`), `id:` and `retry:` carry no usage.
    }

    /// The end of one event.
    fn dispatch(&mut self) {
        let event = self.event.take();
        let data = std::mem::take(&mut self.data);
        if std::mem::replace(&mut self.event_too_long, false) || data.is_empty() {
            return;
        }
        match self.family {
            Family::Anthropic => {
                let named = event.as_deref();
                let usage_event = matches!(named, Some("message_start" | "message_delta"))
                    || (named.is_none() && contains(&data, b"\"usage\""));
                if !usage_event {
                    return;
                }
                if let Ok(value) = serde_json::from_slice::<Value>(&data)
                    && anthropic_event(&value, self.stream.get_or_insert_with(Tokens::default))
                    && (named == Some("message_delta") || value["type"] == "message_delta")
                {
                    self.stream_final = true;
                }
            }
            Family::Openai => {
                if data == b"[DONE]" || !contains(&data, b"\"usage\"") {
                    return;
                }
                if let Ok(value) = serde_json::from_slice::<Value>(&data)
                    && value["usage"].is_object()
                {
                    // Sent once, after the last choice.
                    self.stream = Some(openai_tokens(&value["usage"]));
                    self.stream_final = true;
                }
            }
            Family::Gemini => {
                if !contains(&data, b"usageMetadata") {
                    return;
                }
                if let Ok(value) = serde_json::from_slice::<Value>(&data)
                    && value["usageMetadata"].is_object()
                {
                    self.stream = Some(gemini_tokens(&value["usageMetadata"]));
                    self.stream_final = finished(&value);
                }
            }
        }
    }

    /// The usage found, and where; `None` when there was none to find.
    #[must_use]
    pub fn finish(&mut self) -> Option<Found> {
        match self.mode {
            Mode::Undecided => None,
            Mode::Events => {
                // A last event without its blank line still counts.
                if !self.line.is_empty() {
                    let line = std::mem::take(&mut self.line);
                    self.line(&line);
                }
                self.dispatch();
                self.stream.map(|tokens| Found {
                    tokens,
                    source: Source::Stream,
                    complete: self.stream_final,
                })
            }
            Mode::Body => {
                let value: Value = serde_json::from_slice(self.body.as_deref()?).ok()?;
                body_tokens(self.family, &value).map(|tokens| Found {
                    tokens,
                    source: Source::Body,
                    complete: true,
                })
            }
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn count(value: &Value, key: &str) -> u64 {
    value[key].as_u64().unwrap_or(0)
}

/// Anthropic events: `message_start` carries the input side (and an
/// initial output count), `message_delta` the output count so far; the
/// last one wins. Whether the event had a usage object.
fn anthropic_event(value: &Value, tokens: &mut Tokens) -> bool {
    let usage = if value["message"]["usage"].is_object() {
        &value["message"]["usage"]
    } else {
        &value["usage"]
    };
    if !usage.is_object() {
        return false;
    }
    if usage.get("input_tokens").is_some() {
        tokens.input = count(usage, "input_tokens");
    }
    if usage.get("cache_read_input_tokens").is_some() {
        tokens.cache_read = count(usage, "cache_read_input_tokens");
    }
    if usage.get("cache_creation_input_tokens").is_some() {
        tokens.cache_write = count(usage, "cache_creation_input_tokens");
    }
    if usage.get("output_tokens").is_some() {
        tokens.output = count(usage, "output_tokens");
    }
    true
}

/// Whether a Gemini chunk ends the answer: a candidate has its
/// `finishReason`.
fn finished(chunk: &Value) -> bool {
    chunk["candidates"].as_array().is_some_and(|candidates| {
        candidates
            .iter()
            .any(|candidate| candidate.get("finishReason").is_some_and(|r| !r.is_null()))
    })
}

/// `OpenAI`'s `usage`: cached tokens are part of the prompt tokens.
fn openai_tokens(usage: &Value) -> Tokens {
    let prompt = count(usage, "prompt_tokens");
    let cache_read = count(&usage["prompt_tokens_details"], "cached_tokens").min(prompt);
    Tokens {
        input: prompt - cache_read,
        output: count(usage, "completion_tokens"),
        cache_read,
        cache_write: 0,
    }
}

/// Gemini's `usageMetadata`: thoughts are output too.
fn gemini_tokens(usage: &Value) -> Tokens {
    let prompt = count(usage, "promptTokenCount");
    let cache_read = count(usage, "cachedContentTokenCount").min(prompt);
    Tokens {
        input: prompt - cache_read,
        output: count(usage, "candidatesTokenCount")
            .saturating_add(count(usage, "thoughtsTokenCount")),
        cache_read,
        cache_write: 0,
    }
}

/// A whole answer: its usage object (Gemini's streamed array: the last
/// element that has one).
fn body_tokens(family: Family, value: &Value) -> Option<Tokens> {
    match family {
        Family::Anthropic => {
            if !value["usage"].is_object() {
                return None;
            }
            let mut tokens = Tokens::default();
            anthropic_event(value, &mut tokens);
            Some(tokens)
        }
        Family::Openai => value["usage"]
            .is_object()
            .then(|| openai_tokens(&value["usage"])),
        Family::Gemini => {
            let usage = match value {
                Value::Array(items) => items
                    .iter()
                    .rev()
                    .map(|item| &item["usageMetadata"])
                    .find(|usage| usage.is_object())?,
                _ if value["usageMetadata"].is_object() => &value["usageMetadata"],
                _ => return None,
            };
            Some(gemini_tokens(usage))
        }
    }
}
