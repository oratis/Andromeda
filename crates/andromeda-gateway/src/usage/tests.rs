use std::sync::{Arc, Mutex};

use andromeda_core::ProviderId;

use super::parse::{EVENT_BYTES, USAGE_BYTES};
use super::*;
use crate::proxy::Refusal;
use crate::proxy::body::prepare;
use crate::proxy::route::parse_target;
use crate::registry::{BUILTIN_PROVIDERS, ModelPattern, compile_models};
use crate::secrets::SecretIndex;

fn facts(family: Family) -> RequestFacts {
    RequestFacts {
        family,
        auxiliary: false,
        body_bytes: 300,
        max_output: Some(512),
        choices: 1,
    }
}

/// Runs `frames` through a tap and returns what it delivered.
fn meter(
    facts: RequestFacts,
    price: Option<PriceRow>,
    status: Option<u16>,
    frames: &[&[u8]],
    outcome: Outcome,
) -> Metered {
    let delivered: Arc<Mutex<Vec<Metered>>> = Arc::default();
    let sink = Arc::clone(&delivered);
    let mut tap = UsageTap::new(
        facts,
        price,
        Box::new(move |m| sink.lock().unwrap().push(m)),
    );
    if let Some(status) = status {
        tap.status(status);
    }
    for frame in frames {
        tap.observe(frame);
    }
    tap.finish(outcome);
    let mut delivered = delivered.lock().unwrap();
    assert_eq!(delivered.len(), 1, "exactly one delivery");
    delivered.pop().unwrap()
}

/// Feeds `text` one byte per frame: event and line boundaries never line
/// up with frames in real streams.
fn bytewise(family: Family, text: &str) -> Metered {
    let frames: Vec<&[u8]> = text.as_bytes().chunks(1).collect();
    meter(facts(family), None, Some(200), &frames, Outcome::Complete)
}

const ANTHROPIC_STREAM: &str = "event: message_start\n\
data: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"usage\":{\"input_tokens\":120,\"cache_read_input_tokens\":30,\"cache_creation_input_tokens\":7,\"output_tokens\":1}}}\n\n\
event: content_block_delta\n\
data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"usage: none here\"}}\n\n\
event: message_delta\n\
data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":10}}\n\n\
event: message_delta\n\
data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":24}}\n\n\
event: message_stop\n\
data: {\"type\":\"message_stop\"}\n\n";

#[test]
fn anthropic_streams_take_the_start_and_the_last_delta() {
    let metered = bytewise(Family::Anthropic, ANTHROPIC_STREAM);
    assert_eq!(
        (metered.tokens, metered.source),
        (
            Tokens {
                input: 120,
                output: 24,
                cache_read: 30,
                cache_write: 7
            },
            Source::Stream
        )
    );
    assert_eq!(metered.usage.requests, 1);
    assert_eq!(metered.usage.tokens_in, 157);
    assert_eq!(metered.usage.tokens_out, 24);
    // CRLF line endings read the same.
    let crlf = ANTHROPIC_STREAM.replace('\n', "\r\n");
    assert_eq!(bytewise(Family::Anthropic, &crlf).tokens, metered.tokens);
}

#[test]
fn openai_streams_take_the_last_usage_chunk() {
    let stream = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\"usage\":null}\n\n\
data: {\"choices\":[],\"usage\":{\"prompt_tokens\":200,\"completion_tokens\":9,\"prompt_tokens_details\":{\"cached_tokens\":150}}}\n\n\
data: [DONE]\n\n";
    let metered = bytewise(Family::Openai, stream);
    assert_eq!(
        metered.tokens,
        Tokens {
            input: 50,
            output: 9,
            cache_read: 150,
            cache_write: 0
        }
    );
    assert_eq!(metered.source, Source::Stream);
    let crlf = stream.replace('\n', "\r\n");
    assert_eq!(bytewise(Family::Openai, &crlf).tokens, metered.tokens);
    // Cached never exceeds prompt.
    let odd = "data: {\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":1,\"prompt_tokens_details\":{\"cached_tokens\":9}}}\n\n";
    assert_eq!(bytewise(Family::Openai, odd).tokens.cache_read, 5);
}

#[test]
fn gemini_streams_and_arrays_take_the_last_metadata() {
    let running = "data: {\"candidates\":[{\"index\":0}],\"usageMetadata\":{\"promptTokenCount\":40,\"candidatesTokenCount\":3}}\n\n";
    let last = "data: {\"candidates\":[{\"index\":0,\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":40,\"candidatesTokenCount\":12,\"thoughtsTokenCount\":5,\"cachedContentTokenCount\":10}}\n\n";
    let expected = Tokens {
        input: 30,
        output: 17,
        cache_read: 10,
        cache_write: 0,
    };
    let metered = bytewise(Family::Gemini, &format!("{running}{last}"));
    assert_eq!((metered.tokens, metered.source), (expected, Source::Stream));
    let crlf = format!("{running}{last}").replace('\n', "\r\n");
    assert_eq!(bytewise(Family::Gemini, &crlf).tokens, expected);
    // Running counts alone are not the answer's: the output is estimated.
    let cut = bytewise(Family::Gemini, running);
    assert_eq!(
        (cut.tokens.input, cut.tokens.output, cut.source),
        (40, 512, Source::Estimated)
    );
    // `streamGenerateContent` without `alt=sse`: one JSON array.
    let array = "[{\"candidates\":[]},{\"candidates\":[],\"usageMetadata\":{\"promptTokenCount\":40,\"candidatesTokenCount\":12,\"thoughtsTokenCount\":5,\"cachedContentTokenCount\":10}}]";
    let metered = bytewise(Family::Gemini, array);
    assert_eq!((metered.tokens, metered.source), (expected, Source::Body));
}

#[test]
fn whole_answers_read_their_usage_object() {
    for (family, body, expected) in [
        (
            Family::Anthropic,
            "{\"content\":[],\"usage\":{\"input_tokens\":11,\"output_tokens\":2}}",
            Tokens {
                input: 11,
                output: 2,
                ..Tokens::default()
            },
        ),
        (
            Family::Openai,
            " \n{\"choices\":[],\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":3}}",
            Tokens {
                input: 8,
                output: 3,
                ..Tokens::default()
            },
        ),
        (
            Family::Gemini,
            "{\"candidates\":[],\"usageMetadata\":{\"promptTokenCount\":6,\"candidatesTokenCount\":4}}",
            Tokens {
                input: 6,
                output: 4,
                ..Tokens::default()
            },
        ),
    ] {
        let metered = meter(
            facts(family),
            None,
            Some(200),
            &[body.as_bytes()],
            Outcome::Complete,
        );
        assert_eq!(
            (metered.tokens, metered.source),
            (expected, Source::Body),
            "{family:?}"
        );
    }
}

/// T05 §4.8.1: no usage (none sent, unparsable, cut short) is the
/// conservative estimate: ⌈bytes / 3⌉ in, the request's limit (or 4096)
/// out.
#[test]
fn missing_usage_is_estimated() {
    let no_usage = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n";
    let metered = bytewise(Family::Openai, no_usage);
    assert_eq!(metered.source, Source::Estimated);
    assert_eq!((metered.tokens.input, metered.tokens.output), (100, 512));
    let mut unlimited = facts(Family::Anthropic);
    unlimited.max_output = None;
    unlimited.body_bytes = 301;
    let cut = meter(
        unlimited,
        None,
        Some(200),
        &[b"{\"content\":[{\"type\":\"te"],
        Outcome::UpstreamError,
    );
    assert_eq!(
        (cut.tokens.input, cut.tokens.output, cut.source),
        (101, 4096, Source::Estimated)
    );
    assert_eq!(cut.outcome, Outcome::UpstreamError);
    let empty = meter(
        facts(Family::Gemini),
        None,
        Some(200),
        &[],
        Outcome::ClientAborted,
    );
    assert_eq!(empty.source, Source::Estimated);
    assert_eq!(empty.usage.requests, 1);
}

/// Adversarial (T05 §4.8.1 现状): a stream cut before its final usage
/// cannot be charged for only what it had said by then. A client that
/// hangs up after Anthropic's `message_start` pays the reported input and
/// the estimated output.
#[test]
fn a_stream_cut_before_its_final_usage_pays_the_estimated_output() {
    let (start, rest) = ANTHROPIC_STREAM
        .split_once("event: content_block_delta")
        .unwrap();
    let cut = meter(
        facts(Family::Anthropic),
        None,
        Some(200),
        &[
            start.as_bytes(),
            b"event: content_block_delta\ndata: {\"type\":\"content_",
        ],
        Outcome::ClientAborted,
    );
    assert_eq!(
        (cut.tokens, cut.source),
        (
            Tokens {
                input: 120,
                output: 512,
                cache_read: 30,
                cache_write: 7
            },
            Source::Estimated
        )
    );
    assert_eq!(cut.usage.tokens_out, 512);
    // Once `message_delta` is read, its count stands, however it ends.
    let (through_delta, _) = rest.split_once("event: message_stop").unwrap();
    let late = meter(
        facts(Family::Anthropic),
        None,
        Some(200),
        &[
            start.as_bytes(),
            b"event: content_block_delta",
            through_delta.as_bytes(),
        ],
        Outcome::ClientAborted,
    );
    assert_eq!((late.tokens.output, late.source), (24, Source::Stream));
    // A stream that reports more than the estimate keeps its own count.
    let mut small = facts(Family::Anthropic);
    small.max_output = Some(0);
    let more = meter(
        small,
        None,
        Some(200),
        &[start.as_bytes()],
        Outcome::TimedOut,
    );
    assert_eq!(more.tokens.output, 1);
    // An `OpenAI` stream says nothing until its end: all estimated.
    let openai = meter(
        facts(Family::Openai),
        None,
        Some(200),
        &[b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"],
        Outcome::ClientAborted,
    );
    assert_eq!(
        (openai.tokens.input, openai.tokens.output, openai.source),
        (100, 512, Source::Estimated)
    );
}

/// Adversarial (T05 §4.8.1): an event over 1 MiB is skipped, not buffered
/// without end; usage after it is still found. A body over 16 MiB is not
/// kept either.
#[test]
fn oversized_events_are_skipped() {
    let huge = format!("data: {{\"pad\":\"{}\"}}\n\n", "x".repeat(EVENT_BYTES + 10));
    let usage = "data: {\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":1}}\n\n";
    let frames: Vec<&[u8]> = huge
        .as_bytes()
        .chunks(64 * 1024)
        .chain([usage.as_bytes()])
        .collect();
    let metered = meter(
        facts(Family::Openai),
        None,
        Some(200),
        &frames,
        Outcome::Complete,
    );
    assert_eq!((metered.tokens.input, metered.source), (7, Source::Stream));
    // A usage event that is itself too long is skipped: the estimate.
    let long_usage = format!(
        "data: {{\"usage\":{{\"prompt_tokens\":7}},\"pad\":\"{}\"}}\n\n",
        "x".repeat(EVENT_BYTES)
    );
    let metered = meter(
        facts(Family::Openai),
        None,
        Some(200),
        &[long_usage.as_bytes()],
        Outcome::Complete,
    );
    assert_eq!(metered.source, Source::Estimated);
    // A whole body is not kept, however large: its usage is still read.
    let body = format!(
        "{{\"pad\":\"{}\",\"usage\":{{\"prompt_tokens\":7,\"completion_tokens\":1}}}}",
        "x".repeat(17 * 1024 * 1024)
    );
    let frames: Vec<&[u8]> = body.as_bytes().chunks(1024 * 1024).collect();
    let metered = meter(
        facts(Family::Openai),
        None,
        Some(200),
        &frames,
        Outcome::Complete,
    );
    assert_eq!((metered.tokens.input, metered.source), (7, Source::Body));
    // A usage value past its own limit is not kept: the estimate.
    let body = format!(
        "{{\"usage\":{{\"prompt_tokens\":7,\"completion_tokens\":1,\"pad\":\"{}\"}}}}",
        "x".repeat(USAGE_BYTES)
    );
    let metered = meter(
        facts(Family::Openai),
        None,
        Some(200),
        &[body.as_bytes()],
        Outcome::Complete,
    );
    assert_eq!(metered.source, Source::Estimated);
}

/// T05 §4.8.1 现状: an error status charges the request but no tokens;
/// nothing sent charges nothing; auxiliary requests charge nothing.
#[test]
fn errors_unsent_and_auxiliary_requests() {
    let refused = meter(
        facts(Family::Openai),
        None,
        Some(429),
        &[b"{\"error\":{}}"],
        Outcome::Complete,
    );
    assert_eq!(
        (refused.source, refused.status),
        (Source::ErrorStatus, Some(429))
    );
    assert_eq!(
        (
            refused.usage.requests,
            refused.usage.tokens_in,
            refused.usage.tokens_out
        ),
        (1, 0, 0)
    );
    let unsent = meter(facts(Family::Openai), None, None, &[], Outcome::NotSent);
    assert!(!unsent.chargeable());
    assert_eq!(unsent.usage, Usage::default());
    let mut aux = facts(Family::Anthropic);
    aux.auxiliary = true;
    let counted = meter(
        aux,
        None,
        Some(200),
        &[b"{\"input_tokens\":33,\"usage\":{\"input_tokens\":33,\"output_tokens\":0}}"],
        Outcome::Complete,
    );
    assert_eq!(counted.usage, Usage::default());
    assert!(counted.chargeable());
    assert_eq!(counted.tokens.input, 33);
}

/// T05 §4.8.1: cost is ⌈Σ tokens × rate / 1 000 000⌉, on the estimate too.
#[test]
fn cost_follows_the_price_row() {
    let row = PriceRow {
        provider: ProviderId::new("anthropic").unwrap(),
        models: vec![ModelPattern::parse("claude-*").unwrap()],
        input_usd_micros_per_mtok: 3_000_000,
        output_usd_micros_per_mtok: 15_000_000,
        cache_read_usd_micros_per_mtok: 300_000,
        cache_write_usd_micros_per_mtok: 3_750_000,
    };
    let frames: Vec<&[u8]> = vec![ANTHROPIC_STREAM.as_bytes()];
    let metered = meter(
        facts(Family::Anthropic),
        Some(row.clone()),
        Some(200),
        &frames,
        Outcome::Complete,
    );
    // 120×3 + 24×15 + 30×0.3 + 7×3.75 = 360 + 360 + 9 + 26.25 → 756 (ceiling)
    assert_eq!(metered.usage.cost_usd_micros, 756);
    let estimated = meter(
        facts(Family::Anthropic),
        Some(row),
        Some(200),
        &[],
        Outcome::ClientAborted,
    );
    // 100×3 + 512×15 = 7980
    assert_eq!(estimated.usage.cost_usd_micros, 7980);
}

/// What `prepare` (G7) makes of a POST to `path` with `body`.
fn limits(path: &str, body: &str) -> Result<RequestFacts, Refusal> {
    let models = compile_models(BUILTIN_PROVIDERS, None, None, &SecretIndex::default())
        .unwrap()
        .0;
    let target = parse_target("POST", path, models.providers()).unwrap();
    prepare(&target, body.as_bytes().to_vec(), models.providers())
        .map(|prepared| RequestFacts::of(&prepared, false))
}

const MESSAGES: &str = "/anthropic/v1/messages";
const CHAT: &str = "/openai/chat/completions";
const GENERATE: &str = "/gemini/v1beta/models/gemini-x:generateContent";

#[test]
fn request_limits_are_read_per_family() {
    let max = |path, body| limits(path, body).unwrap().max_output;
    assert_eq!(
        max(MESSAGES, r#"{"model":"m","max_tokens":1024}"#),
        Some(1024)
    );
    // #196 review: a compatible provider may honour either field.
    assert_eq!(
        max(
            CHAT,
            r#"{"model":"m","max_completion_tokens":1,"max_tokens":100000}"#
        ),
        Some(100_000)
    );
    assert_eq!(
        max(CHAT, r#"{"model":"m","max_completion_tokens":20}"#),
        Some(20)
    );
    assert_eq!(
        max(CHAT, r#"{"model":"m","max_tokens":64000.0}"#),
        Some(64000)
    );
    assert_eq!(max(CHAT, r#"{"model":"m","max_tokens":null}"#), None);
    assert_eq!(
        max(
            GENERATE,
            r#"{"contents":[],"generationConfig":{"maxOutputTokens":77}}"#
        ),
        Some(77)
    );
    assert_eq!(
        max(GENERATE, r#"{"contents":[],"generationConfig":null}"#),
        None
    );
    assert_eq!(max(GENERATE, r#"{"max_tokens":5}"#), None);
    let facts = limits(MESSAGES, r#"{"model":"m","max_tokens":9}"#).unwrap();
    assert_eq!((facts.body_bytes, facts.choices), (28, 1));
}

/// Adversarial (#196 review): a limit the estimate cannot read is refused
/// at G7, so no request gets the 4096 default by spelling its limit oddly.
#[test]
fn unreadable_request_limits_are_refused() {
    for (path, body) in [
        (CHAT, r#"{"model":"m","max_tokens":-1}"#),
        (CHAT, r#"{"model":"m","max_tokens":1.5}"#),
        (CHAT, r#"{"model":"m","max_completion_tokens":"100"}"#),
        (CHAT, r#"{"model":"m","n":true}"#),
        (MESSAGES, r#"{"model":"m","max_tokens":[1]}"#),
        (
            GENERATE,
            r#"{"generationConfig":{"maxOutputTokens":10,"maxOutputTokens":90000}}"#,
        ),
        (GENERATE, r#"{"generationConfig":[]}"#),
        (GENERATE, r#"{"generationConfig":{"candidateCount":-2}}"#),
    ] {
        let refusal = limits(path, body).unwrap_err();
        assert_eq!(
            (refusal.status, refusal.reason),
            (400, Some("output_limit")),
            "{body}"
        );
    }
}

/// The estimate covers every answer a request asks for: `OpenAI`'s `n`,
/// Gemini's `candidateCount` (0 reads as 1; only those families have one).
#[test]
fn the_estimate_counts_every_answer_asked_for() {
    let output = |path, body| limits(path, body).unwrap().estimate().output;
    assert_eq!(output(CHAT, r#"{"model":"m","n":3,"max_tokens":100}"#), 300);
    assert_eq!(output(CHAT, r#"{"model":"m","n":2}"#), 8192);
    assert_eq!(output(CHAT, r#"{"model":"m","n":0,"max_tokens":100}"#), 100);
    assert_eq!(
        output(
            GENERATE,
            r#"{"generationConfig":{"candidateCount":4,"maxOutputTokens":10}}"#
        ),
        40
    );
    assert_eq!(
        output(MESSAGES, r#"{"model":"m","n":5,"max_tokens":10}"#),
        10
    );
}

/// Adversarial (#196 review): a count that is not a whole number ≥ 0 is
/// never read as 0. `null` is "not given"; anything else unreadable makes
/// the whole usage the estimate; a number past `u64` saturates.
#[test]
fn unreadable_counts_are_never_zero() {
    let start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":48000,\"output_tokens\":1}}}\n\n";
    let delta = |usage: &str| {
        format!(
            "{start}event: message_delta\ndata: {{\"type\":\"message_delta\",\"usage\":{usage}}}\n\n"
        )
    };
    // `null` input in the delta keeps the start's input.
    let nulled = bytewise(
        Family::Anthropic,
        &delta(r#"{"input_tokens":null,"output_tokens":900}"#),
    );
    assert_eq!(
        (nulled.tokens.input, nulled.tokens.output, nulled.source),
        (48000, 900, Source::Stream)
    );
    for bad in ["-1", "1.5", "\"900\"", "{}"] {
        let metered = bytewise(
            Family::Anthropic,
            &delta(&format!(r#"{{"output_tokens":{bad}}}"#)),
        );
        assert_eq!(
            (metered.tokens.input, metered.tokens.output, metered.source),
            (100, 512, Source::Estimated),
            "{bad}"
        );
    }
    let whole = bytewise(Family::Anthropic, &delta(r#"{"output_tokens":1e3}"#));
    assert_eq!((whole.tokens.output, whole.source), (1000, Source::Stream));
    let huge = bytewise(
        Family::Anthropic,
        &delta(r#"{"output_tokens":18446744073709551616}"#),
    );
    assert_eq!(huge.usage.tokens_out, u64::MAX);
    // A delta without its start: the input side is estimated.
    let alone = bytewise(
        Family::Anthropic,
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":900}}\n\n",
    );
    assert_eq!(
        (alone.tokens.input, alone.tokens.output, alone.source),
        (100, 900, Source::Estimated)
    );
    // `OpenAI`: both counts are required.
    let missing = bytewise(
        Family::Openai,
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":200}}\n\n",
    );
    assert_eq!(missing.source, Source::Estimated);
    let negative = bytewise(
        Family::Openai,
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":200,\"completion_tokens\":-5}}\n\n",
    );
    assert_eq!(negative.source, Source::Estimated);
    // Gemini leaves out zeros, but a bad count is still bad.
    let gemini = bytewise(
        Family::Gemini,
        "data: {\"candidates\":[{\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":\"40\"}}\n\n",
    );
    assert_eq!(gemini.source, Source::Estimated);
    // Whole bodies too.
    for (family, body) in [
        (
            Family::Anthropic,
            r#"{"usage":{"input_tokens":"10","output_tokens":5}}"#,
        ),
        (Family::Anthropic, r#"{"usage":{"input_tokens":10}}"#),
        (Family::Openai, r#"{"usage":{"prompt_tokens":10}}"#),
        (Family::Openai, r#"{"usage":null}"#),
    ] {
        let metered = meter(
            facts(family),
            None,
            Some(200),
            &[body.as_bytes()],
            Outcome::Complete,
        );
        assert_eq!(metered.source, Source::Estimated, "{body}");
    }
}

/// #196 review: a stream is final only when every answer is: Gemini's
/// `finishReason` for each candidate asked for, `OpenAI`'s running usage
/// only on the chunk that finishes the choices.
#[test]
fn a_stream_is_final_only_when_every_answer_is() {
    let mut two = facts(Family::Gemini);
    two.choices = 2;
    let first = "data: {\"candidates\":[{\"index\":0,\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":40,\"candidatesTokenCount\":12}}\n\n";
    let second = "data: {\"candidates\":[{\"index\":1,\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":40,\"candidatesTokenCount\":30}}\n\n";
    let trailing =
        "data: {\"usageMetadata\":{\"promptTokenCount\":40,\"candidatesTokenCount\":31}}\n\n";
    let run = |facts, text: &str| {
        meter(
            facts,
            None,
            Some(200),
            &[text.as_bytes()],
            Outcome::ClientAborted,
        )
    };
    let cut = run(two, first);
    assert_eq!(
        (cut.tokens.output, cut.source),
        (1024, Source::Estimated),
        "one of two answers finished"
    );
    let done = run(two, &format!("{first}{second}{trailing}"));
    assert_eq!((done.tokens.output, done.source), (31, Source::Stream));
    let running = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"},\"finish_reason\":null}],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":1}}\n\n";
    let last = "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":700}}\n\n";
    let cut = run(facts(Family::Openai), running);
    assert_eq!((cut.tokens.output, cut.source), (512, Source::Estimated));
    let done = run(facts(Family::Openai), &format!("{running}{last}"));
    assert_eq!((done.tokens.output, done.source), (700, Source::Stream));
}

/// #196 review: an error event before any usage means nothing was
/// generated, as for an error status; after usage it is a cut stream.
#[test]
fn an_error_event_before_usage_charges_no_tokens() {
    for (family, text) in [
        (
            Family::Anthropic,
            "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}\n\n",
        ),
        (
            Family::Openai,
            "data: {\"error\":{\"message\":\"overloaded\"}}\n\n",
        ),
        (
            Family::Gemini,
            "data: {\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}\n\n",
        ),
    ] {
        let metered = bytewise(family, text);
        assert_eq!(
            (
                metered.source,
                metered.usage.requests,
                metered.usage.tokens_in
            ),
            (Source::ErrorEvent, 1, 0),
            "{family:?}"
        );
    }
    let (start, _) = ANTHROPIC_STREAM
        .split_once("event: content_block_delta")
        .unwrap();
    let late = bytewise(
        Family::Anthropic,
        &format!("{start}event: error\ndata: {{\"type\":\"error\"}}\n\n"),
    );
    assert_eq!(
        (late.tokens.input, late.tokens.output, late.source),
        (120, 512, Source::Estimated)
    );
}

/// Adversarial (#196 review): only the top-level `usage` of a whole body
/// counts, wherever a nested one (a tool's input, say) or the text of one
/// appears; a body cut short or followed by more is not read.
#[test]
fn whole_bodies_count_only_their_top_level_usage() {
    let nested = r#"{"content":[{"type":"tool_use","input":{"usage":{"input_tokens":1,"output_tokens":1}}},{"type":"text","text":"\"usage\":{\"input_tokens\":2}"}],"usage":{"input_tokens":500,"output_tokens":60},"tail":{"usage":{"input_tokens":3,"output_tokens":3}}}"#;
    let metered = meter(
        facts(Family::Anthropic),
        None,
        Some(200),
        &[nested.as_bytes()],
        Outcome::Complete,
    );
    assert_eq!(
        (metered.tokens.input, metered.tokens.output, metered.source),
        (500, 60, Source::Body)
    );
    let frames: Vec<&[u8]> = nested.as_bytes().chunks(1).collect();
    let bytewise_body = meter(
        facts(Family::Anthropic),
        None,
        Some(200),
        &frames,
        Outcome::Complete,
    );
    assert_eq!(bytewise_body.tokens, metered.tokens);
    let array = r#"[{"candidates":[{"content":{"parts":[{"functionCall":{"args":{"usageMetadata":{"promptTokenCount":1}}}}]}}]},{"usageMetadata":{"promptTokenCount":70,"candidatesTokenCount":8}}]"#;
    let metered = meter(
        facts(Family::Gemini),
        None,
        Some(200),
        &[array.as_bytes()],
        Outcome::Complete,
    );
    assert_eq!((metered.tokens.input, metered.tokens.output), (70, 8));
    for broken in [&nested[..nested.len() - 1], &format!("{nested} {{}}")] {
        let metered = meter(
            facts(Family::Anthropic),
            None,
            Some(200),
            &[broken.as_bytes()],
            Outcome::Complete,
        );
        assert_eq!(metered.source, Source::Estimated);
    }
}

/// #196 re-review: Google's parser takes `snake_case` too; both spellings
/// are read, and a field in both is refused.
#[test]
fn gemini_limits_are_read_in_either_spelling() {
    let facts = limits(
        GENERATE,
        r#"{"generation_config":{"candidate_count":8,"max_output_tokens":65536}}"#,
    )
    .unwrap();
    assert_eq!((facts.max_output, facts.choices), (Some(65536), 8));
    let mixed = limits(
        GENERATE,
        r#"{"generationConfig":{"max_output_tokens":100,"candidateCount":2}}"#,
    )
    .unwrap();
    assert_eq!((mixed.max_output, mixed.choices), (Some(100), 2));
    for body in [
        r#"{"generationConfig":{"maxOutputTokens":10,"max_output_tokens":90000}}"#,
        r#"{"generationConfig":{"candidateCount":1,"candidate_count":8}}"#,
        r#"{"generationConfig":{},"generation_config":{"maxOutputTokens":9}}"#,
        r#"{"generation_config":{"max_output_tokens":"9"}}"#,
    ] {
        let refusal = limits(GENERATE, body).unwrap_err();
        assert_eq!(refusal.reason, Some("output_limit"), "{body}");
    }
}

/// #196 re-review: an error after content is a cut stream, charged the
/// estimate, not 0 as an error that comes first is.
#[test]
fn an_error_after_content_is_a_cut_stream() {
    let content = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"many tokens\"},\"finish_reason\":null}]}\n\n";
    let error = "data: {\"error\":{\"message\":\"upstream reset\"}}\n\n";
    let late = bytewise(Family::Openai, &format!("{content}{error}"));
    assert_eq!(
        (late.tokens.input, late.tokens.output, late.source),
        (100, 512, Source::Estimated)
    );
    let first = bytewise(Family::Openai, error);
    assert_eq!(first.source, Source::ErrorEvent);
    let gemini = bytewise(
        Family::Gemini,
        "data: {\"candidates\":[{\"index\":0}]}\n\ndata: {\"error\":{\"code\":500}}\n\n",
    );
    assert_eq!(gemini.source, Source::Estimated);
}

/// #196 re-review: Anthropic's closing `message_delta` makes the usage
/// final only when it gives the output count.
#[test]
fn a_delta_without_its_output_count_is_not_final() {
    let start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":120,\"output_tokens\":1}}}\n\n";
    for usage in [r#"{"output_tokens":null}"#, "{}"] {
        let metered = bytewise(
            Family::Anthropic,
            &format!(
                "{start}event: message_delta\ndata: {{\"type\":\"message_delta\",\"usage\":{usage}}}\n\n"
            ),
        );
        assert_eq!(
            (metered.tokens.input, metered.tokens.output, metered.source),
            (120, 512, Source::Estimated),
            "{usage}"
        );
    }
}
