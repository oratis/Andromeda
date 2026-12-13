use super::*;

/// T05 §4.11.3's kinds: the gateway's own code first, then the provider's
/// status; a 2xx without a code is no failure.
#[test]
fn answers_are_classified_by_code_then_status() {
    let kind = |status, code| classify(status, code, b"{}").map(|error| error.kind);
    assert_eq!(kind(200, None), None);
    assert_eq!(kind(204, None), None);
    for (status, code, expected) in [
        (401, None, ProbeErrorKind::AuthFailed),
        (403, None, ProbeErrorKind::AuthFailed),
        (404, None, ProbeErrorKind::NotFound),
        (429, None, ProbeErrorKind::RateLimited),
        (500, None, ProbeErrorKind::UpstreamError),
        (529, Some("upstream_error"), ProbeErrorKind::UpstreamError),
        (429, Some("upstream_error"), ProbeErrorKind::RateLimited),
        (422, Some("secret_missing"), ProbeErrorKind::SecretMissing),
        (422, Some("provider_unknown"), ProbeErrorKind::Disabled),
        (
            401,
            Some("upstream_auth_failed"),
            ProbeErrorKind::AuthFailed,
        ),
        (502, Some("upstream_unavailable"), ProbeErrorKind::Network),
        (504, Some("upstream_timeout"), ProbeErrorKind::Timeout),
        (429, Some("budget_exhausted"), ProbeErrorKind::RateLimited),
        (503, Some("gateway_busy"), ProbeErrorKind::RateLimited),
        (503, Some("stopped"), ProbeErrorKind::UpstreamError),
        (
            503,
            Some("storage_unavailable"),
            ProbeErrorKind::UpstreamError,
        ),
    ] {
        assert_eq!(kind(status, code), Some(expected), "{status} {code:?}");
    }
    // The gateway's message, cut; otherwise the status.
    let long = json!({"error": {"message": "x".repeat(1000)}}).to_string();
    let error = classify(502, Some("upstream_unavailable"), long.as_bytes()).unwrap();
    assert_eq!(error.message.len(), MESSAGE_BYTES);
    let error = classify(500, None, b"<html>").unwrap();
    assert_eq!(error.message, "the provider answered HTTP 500");
}

/// Model lists in each family's format; anything else is no list.
#[test]
fn model_lists_are_read_per_family() {
    let openai = br#"{"object":"list","data":[{"id":"gpt-a"},{"id":"gpt-b"},{"name":"x"}]}"#;
    assert_eq!(listed(Family::Openai, openai).unwrap(), ["gpt-a", "gpt-b"]);
    let anthropic = br#"{"data":[{"id":"claude-a"}],"has_more":false}"#;
    assert_eq!(listed(Family::Anthropic, anthropic).unwrap(), ["claude-a"]);
    let gemini = br#"{"models":[{"name":"models/gemini-a"},{"name":"tunedModels/t"}]}"#;
    assert_eq!(
        listed(Family::Gemini, gemini).unwrap(),
        ["gemini-a", "tunedModels/t"]
    );
    assert_eq!(listed(Family::Openai, b"not json"), None);
    assert_eq!(listed(Family::Gemini, openai), None);
}

/// #210 review: a list with another page says nothing about a model; a
/// model outside the first page is not "not listed".
#[test]
fn a_paged_list_says_nothing_about_a_model() {
    let anthropic = br#"{"data":[{"id":"claude-a"}],"has_more":true,"last_id":"claude-a"}"#;
    assert_eq!(listed(Family::Anthropic, anthropic), None);
    let gemini = br#"{"models":[{"name":"models/gemini-a"}],"nextPageToken":"abc"}"#;
    assert_eq!(listed(Family::Gemini, gemini), None);
    let last_page = br#"{"models":[{"name":"models/gemini-a"}],"nextPageToken":""}"#;
    assert_eq!(listed(Family::Gemini, last_page).unwrap(), ["gemini-a"]);
    let names = vec!["a".to_owned()];
    assert_eq!(listed_in(Some(&names), Some("a")), Some(true));
    assert_eq!(listed_in(Some(&names), Some("b")), Some(false));
    assert_eq!(listed_in(None, Some("b")), None);
    assert_eq!(listed_in(Some(&names), None), None);
}

/// 00 §8: the wire format of a probe's answer, locked.
#[test]
fn the_probe_result_has_a_golden_shape() {
    let at: DateTime<Utc> = "2026-12-03T15:02:12Z".parse().unwrap();
    let passed = ProbeResult {
        provider: ProviderId::new("anthropic").unwrap(),
        ok: true,
        http_status: Some(200),
        latency_ms: Some(212),
        checked_at: at,
        model: Some("claude-a".to_owned()),
        model_listed: Some(true),
        models_sample: Some(vec!["claude-a".to_owned(), "claude-b".to_owned()]),
        error: None,
    };
    let failed = ProbeResult {
        provider: ProviderId::new("openrouter").unwrap(),
        ok: false,
        http_status: Some(401),
        latency_ms: Some(80),
        checked_at: at,
        model: None,
        model_listed: None,
        models_sample: None,
        error: Some(failure(
            ProbeErrorKind::AuthFailed,
            "the provider answered HTTP 401",
        )),
    };
    crate::golden::assert_golden("probe_results", &[passed, failed]);
}

/// T08's check: `ok`, and not a list that leaves the model out.
#[test]
fn a_route_is_ok_unless_the_list_leaves_its_model_out() {
    let result = |ok, model_listed| ProbeResult {
        provider: ProviderId::new("openai").unwrap(),
        ok,
        http_status: Some(200),
        latency_ms: Some(1),
        checked_at: Utc::now(),
        model: Some("m".to_owned()),
        model_listed,
        models_sample: None,
        error: None,
    };
    assert!(result(true, Some(true)).route_ok());
    assert!(result(true, None).route_ok());
    assert!(!result(true, Some(false)).route_ok());
    assert!(!result(false, Some(true)).route_ok());
}
