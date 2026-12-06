//! Reading usage out of a response as it streams by (T05 §4.8.1).
//!
//! A response is either server-sent events (`data:` lines, as streamed
//! answers are) or one JSON document (whole answers; Gemini's
//! `streamGenerateContent` without `alt=sse` is a JSON array). Which one is
//! decided by the first byte that is not white space.
//!
//! Events are cut at line boundaries whatever the frame boundaries are; one
//! line or event is kept up to [`EVENT_BYTES`], past which it is skipped
//! (the bytes still reach the client). A whole body is never kept: a small
//! scanner follows its nesting and keeps only the value of its top-level
//! `usage` (Gemini: `usageMetadata`, also of each element of an array), up
//! to [`USAGE_BYTES`]. So a response costs the reader at most about
//! 2 × [`EVENT_BYTES`] of memory, and nothing is parsed but small values.
//!
//! A stream's usage is final only once the event that ends it has been
//! read: Anthropic's `message_delta` (after a `message_start` that gave the
//! input side), `OpenAI`'s usage chunk without unfinished choices, Gemini's
//! chunk with a `finishReason` for every answer asked for. Counts read
//! before that are [`Found::complete`] `false`, and the caller estimates
//! the output side rather than charge a stream cut short for the little it
//! had said.
//!
//! A count is a whole number ≥ 0 (`null` or absent: not given). Anything
//! else — negative, fractional, a string — makes the usage unreadable, and
//! the estimate applies; a number past `u64` saturates. Anthropic's and
//! `OpenAI`'s required counts must be there; Gemini leaves out zeros.

use std::collections::BTreeSet;

use serde_json::Value;

use super::{Source, Tokens};
use crate::registry::Family;

/// Largest line, and largest event, the reader keeps.
pub const EVENT_BYTES: usize = 32 * 1024;
/// Largest `usage` value kept from a whole body.
pub const USAGE_BYTES: usize = 32 * 1024;

/// What a response reported, so far.
#[derive(Debug, Clone, Copy, Default)]
struct Reported {
    tokens: Tokens,
    /// Anthropic: an `input_tokens` was read.
    input_seen: bool,
    /// The event that ends the stream was read.
    final_seen: bool,
    /// A count was not a whole number ≥ 0, or a required one was missing.
    unreadable: bool,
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

enum Mode {
    /// Only white space so far.
    Undecided,
    Events,
    Body(Scanner),
}

/// The usage reader of one response.
pub struct Extractor {
    family: Family,
    /// How many answers the request asked for: a Gemini stream is final
    /// once each has its `finishReason`.
    choices: u64,
    mode: Mode,
    /// The current, unfinished line.
    line: Vec<u8>,
    line_too_long: bool,
    /// The current event's `event:` name and `data:` lines.
    event: Option<String>,
    data: Vec<u8>,
    event_too_long: bool,
    /// Data events read so far.
    events: u64,
    /// The provider sent an error event, after this many data events.
    error_at: Option<u64>,
    stream: Option<Reported>,
    /// Gemini: the answers (candidate indexes) that have finished.
    finished: BTreeSet<u64>,
}

impl Extractor {
    #[must_use]
    pub fn new(family: Family, choices: u64) -> Self {
        Self {
            family,
            choices: choices.max(1),
            mode: Mode::Undecided,
            line: Vec::new(),
            line_too_long: false,
            event: None,
            data: Vec::new(),
            event_too_long: false,
            events: 0,
            error_at: None,
            stream: None,
            finished: BTreeSet::new(),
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
            self.mode = match frame[0] {
                b'{' => Mode::Body(Scanner::new(1, self.usage_key())),
                b'[' => Mode::Body(Scanner::new(2, self.usage_key())),
                _ => Mode::Events,
            };
        }
        match &mut self.mode {
            Mode::Undecided => {}
            Mode::Body(scanner) => scanner.feed(frame),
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

    fn usage_key(&self) -> &'static [u8] {
        match self.family {
            Family::Gemini => b"usageMetadata",
            Family::Anthropic | Family::Openai => b"usage",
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

    /// The current event is an error: note after how many others.
    fn error_event(&mut self) {
        if self.error_at.is_none() {
            self.error_at = Some(self.events - 1);
        }
    }

    /// The end of one event.
    fn dispatch(&mut self) {
        let event = self.event.take();
        let data = std::mem::take(&mut self.data);
        if std::mem::replace(&mut self.event_too_long, false) || data.is_empty() {
            return;
        }
        self.events += 1;
        match self.family {
            Family::Anthropic => self.anthropic(event.as_deref(), &data),
            Family::Openai => self.openai(&data),
            Family::Gemini => self.gemini(&data),
        }
    }

    fn anthropic(&mut self, name: Option<&str>, data: &[u8]) {
        if name == Some("error") {
            self.error_event();
            return;
        }
        let usage_event = matches!(name, Some("message_start" | "message_delta"))
            || (name.is_none() && (contains(data, b"\"usage\"") || contains(data, b"\"error\"")));
        if !usage_event {
            return;
        }
        let Ok(value) = serde_json::from_slice::<Value>(data) else {
            return;
        };
        if value["type"] == "error" {
            self.error_event();
            return;
        }
        let reported = self.stream.get_or_insert_with(Reported::default);
        // Final only with its output count (#196 review): a delta whose
        // usage lacks it leaves `message_start`'s count of 1 standing.
        if anthropic_usage(&value, reported)
            && (name == Some("message_delta") || value["type"] == "message_delta")
            && has_count(&value["usage"], "output_tokens")
        {
            reported.final_seen = true;
        }
    }

    fn openai(&mut self, data: &[u8]) {
        if data == b"[DONE]" {
            return;
        }
        let has_usage = contains(data, b"\"usage\"");
        if !has_usage && !contains(data, b"\"error\"") {
            return;
        }
        let Ok(value) = serde_json::from_slice::<Value>(data) else {
            return;
        };
        if value["error"].is_object() {
            self.error_event();
            return;
        }
        if !value["usage"].is_object() {
            return;
        }
        let mut reported = Reported::default();
        openai_usage(&value["usage"], &mut reported);
        // Sent once, after the last choice; a provider that sends running
        // usage on every chunk (vLLM's `continuous_usage_stats`) is final
        // only on the chunk that finishes every choice.
        reported.final_seen = match &value["choices"] {
            Value::Array(choices) => choices
                .iter()
                .all(|choice| !choice["finish_reason"].is_null()),
            _ => true,
        };
        self.stream = Some(reported);
    }

    fn gemini(&mut self, data: &[u8]) {
        let has_usage = contains(data, b"usageMetadata");
        if !has_usage && !contains(data, b"finishReason") && !contains(data, b"\"error\"") {
            return;
        }
        let Ok(value) = serde_json::from_slice::<Value>(data) else {
            return;
        };
        if value["error"].is_object() {
            self.error_event();
            return;
        }
        if let Some(candidates) = value["candidates"].as_array() {
            for candidate in candidates {
                if candidate
                    .get("finishReason")
                    .is_some_and(|reason| !reason.is_null())
                {
                    self.finished
                        .insert(candidate["index"].as_u64().unwrap_or(0));
                }
            }
        }
        if value["usageMetadata"].is_object() {
            let mut reported = Reported::default();
            gemini_usage(&value["usageMetadata"], &mut reported);
            self.stream = Some(reported);
        }
    }

    /// The usage found, and where; `None` when there was none, or it was
    /// unreadable: the estimate applies.
    #[must_use]
    pub fn finish(&mut self) -> Option<Found> {
        if matches!(self.mode, Mode::Events) {
            // A last event without its blank line still counts.
            if !self.line.is_empty() {
                let line = std::mem::take(&mut self.line);
                self.line(&line);
            }
            self.dispatch();
        }
        match &self.mode {
            Mode::Undecided => None,
            Mode::Events => match self.stream {
                Some(reported) if reported.unreadable => None,
                Some(reported) => {
                    let complete = match self.family {
                        Family::Anthropic => reported.final_seen && reported.input_seen,
                        Family::Openai => reported.final_seen,
                        Family::Gemini => self.finished.len() as u64 >= self.choices,
                    };
                    Some(Found {
                        tokens: reported.tokens,
                        source: Source::Stream,
                        complete,
                    })
                }
                // An error as the first event: nothing was generated. An
                // error after content (vLLM and OpenRouter send `OpenAI`
                // errors mid-stream) is a cut stream: the estimate.
                None if self.error_at == Some(0) => Some(Found {
                    tokens: Tokens::default(),
                    source: Source::ErrorEvent,
                    complete: true,
                }),
                None => None,
            },
            Mode::Body(scanner) => {
                let usage = scanner.usage()?;
                let value: Value = serde_json::from_slice(usage).ok()?;
                if !value.is_object() {
                    return None;
                }
                let mut reported = Reported::default();
                match self.family {
                    Family::Anthropic => {
                        anthropic_usage(&serde_json::json!({ "usage": value }), &mut reported);
                        if !reported.input_seen || !has_count(&value, "output_tokens") {
                            reported.unreadable = true;
                        }
                    }
                    Family::Openai => openai_usage(&value, &mut reported),
                    Family::Gemini => gemini_usage(&value, &mut reported),
                }
                (!reported.unreadable).then_some(Found {
                    tokens: reported.tokens,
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

/// One count: not given, a whole number ≥ 0, or not readable.
enum Count {
    Absent,
    Value(u64),
    Bad,
}

#[allow(
    clippy::float_cmp,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "an exact whole-number check of a finite, non-negative float below 2^64"
)]
fn count(value: &Value, key: &str) -> Count {
    match value.get(key) {
        None | Some(Value::Null) => Count::Absent,
        Some(Value::Number(number)) => match number.as_u64() {
            Some(whole) => Count::Value(whole),
            None => match number.as_f64() {
                // Past `u64` (serde_json reads such integers as floats).
                Some(float) if float >= 18_446_744_073_709_551_615.0 => Count::Value(u64::MAX),
                Some(float) if float >= 0.0 && float.trunc() == float => Count::Value(float as u64),
                _ => Count::Bad,
            },
        },
        Some(_) => Count::Bad,
    }
}

fn has_count(value: &Value, key: &str) -> bool {
    matches!(count(value, key), Count::Value(_))
}

/// Applies one count: sets `slot` when given; a bad one makes the usage
/// unreadable. Whether it was given.
fn apply(value: &Value, key: &str, slot: &mut u64, unreadable: &mut bool) -> bool {
    match count(value, key) {
        Count::Absent => false,
        Count::Value(count) => {
            *slot = count;
            true
        }
        Count::Bad => {
            *unreadable = true;
            false
        }
    }
}

/// Anthropic events: `message_start` carries the input side (and an
/// initial output count), `message_delta` the output count so far (and,
/// in newer API versions, the input side again); the last given count of
/// each kind wins. Whether the event had a usage object.
fn anthropic_usage(value: &Value, reported: &mut Reported) -> bool {
    let usage = if value["message"]["usage"].is_object() {
        &value["message"]["usage"]
    } else {
        &value["usage"]
    };
    if !usage.is_object() {
        return false;
    }
    let tokens = &mut reported.tokens;
    let bad = &mut reported.unreadable;
    if apply(usage, "input_tokens", &mut tokens.input, bad) {
        reported.input_seen = true;
    }
    apply(
        usage,
        "cache_read_input_tokens",
        &mut tokens.cache_read,
        bad,
    );
    apply(
        usage,
        "cache_creation_input_tokens",
        &mut tokens.cache_write,
        bad,
    );
    apply(usage, "output_tokens", &mut tokens.output, bad);
    true
}

/// `OpenAI`'s `usage`: `prompt_tokens` and `completion_tokens` are
/// required; cached tokens are part of the prompt tokens.
fn openai_usage(usage: &Value, reported: &mut Reported) {
    let mut prompt = 0;
    let mut cached = 0;
    let bad = &mut reported.unreadable;
    let prompt_given = apply(usage, "prompt_tokens", &mut prompt, bad);
    let completion_given = apply(usage, "completion_tokens", &mut reported.tokens.output, bad);
    if !prompt_given || !completion_given {
        *bad = true;
    }
    if usage["prompt_tokens_details"].is_object() {
        apply(
            &usage["prompt_tokens_details"],
            "cached_tokens",
            &mut cached,
            bad,
        );
    }
    let cache_read = cached.min(prompt);
    reported.tokens.cache_read = cache_read;
    reported.tokens.input = prompt - cache_read;
}

/// Gemini's `usageMetadata`, which leaves out zero counts: thoughts are
/// output; a tool-use prompt is input on top of the prompt.
fn gemini_usage(usage: &Value, reported: &mut Reported) {
    let [
        mut prompt,
        mut cached,
        mut tool,
        mut candidates,
        mut thoughts,
    ] = [0; 5];
    let bad = &mut reported.unreadable;
    apply(usage, "promptTokenCount", &mut prompt, bad);
    apply(usage, "cachedContentTokenCount", &mut cached, bad);
    apply(usage, "toolUsePromptTokenCount", &mut tool, bad);
    apply(usage, "candidatesTokenCount", &mut candidates, bad);
    apply(usage, "thoughtsTokenCount", &mut thoughts, bad);
    let cache_read = cached.min(prompt);
    reported.tokens = Tokens {
        input: (prompt - cache_read).saturating_add(tool),
        output: candidates.saturating_add(thoughts),
        cache_read,
        cache_write: 0,
    };
}

/// Where the scanner is in the JSON text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lex {
    Outside,
    InString,
    /// After a backslash in a string.
    Escaped,
}

/// Follows a whole JSON body's nesting without keeping it, and keeps the
/// value of `key` in the objects at depth `target` (1: the body itself;
/// 2: each element of a top-level array), the last one if several.
struct Scanner {
    target: u32,
    key: &'static [u8],
    depth: u32,
    lex: Lex,
    /// The current string, when it is at `target` depth and no longer than
    /// `key`.
    string: Option<Vec<u8>>,
    /// The last string completed at `target` depth: a key if `:` follows.
    last_string: Option<Vec<u8>>,
    /// The value being kept, from the byte after its `:`.
    capture: Option<Vec<u8>>,
    found: Option<Vec<u8>>,
    /// The value outgrew [`USAGE_BYTES`], or the body is not one value.
    unusable: bool,
    /// The top-level value has ended.
    closed: bool,
}

impl Scanner {
    fn new(target: u32, key: &'static [u8]) -> Self {
        Self {
            target,
            key,
            depth: 0,
            lex: Lex::Outside,
            string: None,
            last_string: None,
            capture: None,
            found: None,
            unusable: false,
            closed: false,
        }
    }

    fn feed(&mut self, frame: &[u8]) {
        for &byte in frame {
            if self.closed {
                if !byte.is_ascii_whitespace() {
                    // More after the value: not one JSON document.
                    self.unusable = true;
                }
                continue;
            }
            if let Some(capture) = &mut self.capture {
                capture.push(byte);
                if capture.len() > USAGE_BYTES {
                    self.capture = None;
                    self.unusable = true;
                }
            }
            if self.lex == Lex::Outside {
                self.structure_byte(byte);
            } else {
                self.string_byte(byte);
            }
        }
    }

    fn string_byte(&mut self, byte: u8) {
        if self.lex == Lex::Escaped {
            self.lex = Lex::InString;
        } else if byte == b'\\' {
            self.lex = Lex::Escaped;
        } else if byte == b'"' {
            self.lex = Lex::Outside;
            if let Some(string) = self.string.take() {
                self.last_string = Some(string);
            }
            return;
        }
        if let Some(string) = &mut self.string {
            string.push(byte);
            if string.len() > self.key.len() {
                self.string = None;
            }
        }
    }

    fn structure_byte(&mut self, byte: u8) {
        match byte {
            b'"' => {
                self.lex = Lex::InString;
                self.last_string = None;
                self.string = (self.depth == self.target).then(Vec::new);
            }
            b'{' | b'[' => self.depth += 1,
            b'}' | b']' => {
                if self.depth == self.target {
                    self.end_capture();
                }
                self.depth = self.depth.saturating_sub(1);
                if self.depth == 0 {
                    self.closed = true;
                }
            }
            b':' if self.depth == self.target => {
                if self.last_string.as_deref() == Some(self.key) {
                    self.capture = Some(Vec::new());
                }
                self.last_string = None;
            }
            b',' if self.depth == self.target => {
                self.end_capture();
                self.last_string = None;
            }
            _ => {}
        }
    }

    /// The value ended at its `,` or closing bracket, which the capture
    /// took too.
    fn end_capture(&mut self) {
        if let Some(mut capture) = self.capture.take() {
            capture.pop();
            self.found = Some(capture);
        }
    }

    /// The kept value, if the body was one whole JSON value.
    fn usage(&self) -> Option<&[u8]> {
        if !self.closed || self.unusable {
            return None;
        }
        self.found.as_deref()
    }
}
