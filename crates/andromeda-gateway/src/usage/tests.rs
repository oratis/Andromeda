use std::sync::{Arc, Mutex};

use andromeda_core::ProviderId;

use super::parse::{BODY_BYTES, EVENT_BYTES};
use super::*;
use crate::registry::ModelPattern;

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
    // A whole body over 16 MiB is not kept: the estimate, even though its
    // usage is right there at the end.
    let body = format!(
        "{{\"pad\":\"{}\",\"usage\":{{\"prompt_tokens\":7,\"completion_tokens\":1}}}}",
        "x".repeat(BODY_BYTES)
    );
    let frames: Vec<&[u8]> = body.as_bytes().chunks(1024 * 1024).collect();
    let metered = meter(
        facts(Family::Openai),
        None,
        Some(200),
        &frames,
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
        &[b"{\"input_tokens\":33,\"usage\":{\"input_tokens\":33}}"],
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

#[test]
fn request_limits_are_read_per_family() {
    let read = |family, body: &str| RequestFacts::read(family, false, body.as_bytes()).max_output;
    assert_eq!(
        read(Family::Anthropic, r#"{"model":"m","max_tokens":1024}"#),
        Some(1024)
    );
    assert_eq!(
        read(
            Family::Openai,
            r#"{"max_tokens":10,"max_completion_tokens":20}"#
        ),
        Some(20)
    );
    assert_eq!(read(Family::Openai, r#"{"max_tokens":10}"#), Some(10));
    assert_eq!(
        read(
            Family::Gemini,
            r#"{"contents":[],"generationConfig":{"maxOutputTokens":77}}"#
        ),
        Some(77)
    );
    assert_eq!(read(Family::Gemini, r#"{"max_tokens":5}"#), None);
    assert_eq!(read(Family::Anthropic, "not json"), None);
    let facts = RequestFacts::read(Family::Anthropic, true, br#"{"max_tokens":9}"#);
    assert_eq!(
        (facts.body_bytes, facts.auxiliary, facts.choices),
        (16, true, 1)
    );
}

/// The estimate covers every answer a request asks for: `OpenAI`'s `n`,
/// Gemini's `candidateCount` (0 reads as 1; only those families have one).
#[test]
fn the_estimate_counts_every_answer_asked_for() {
    let output = |family, body: &str| {
        RequestFacts::read(family, false, body.as_bytes())
            .estimate()
            .output
    };
    assert_eq!(output(Family::Openai, r#"{"n":3,"max_tokens":100}"#), 300);
    assert_eq!(output(Family::Openai, r#"{"n":2}"#), 8192);
    assert_eq!(output(Family::Openai, r#"{"n":0,"max_tokens":100}"#), 100);
    assert_eq!(
        output(
            Family::Gemini,
            r#"{"generationConfig":{"candidateCount":4,"maxOutputTokens":10}}"#
        ),
        40
    );
    assert_eq!(output(Family::Anthropic, r#"{"n":5,"max_tokens":10}"#), 10);
}
