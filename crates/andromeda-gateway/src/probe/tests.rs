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

/// Model lists in each family's format; anything else lists nothing.
#[test]
fn model_lists_are_read_per_family() {
    let openai = br#"{"object":"list","data":[{"id":"gpt-a"},{"id":"gpt-b"},{"name":"x"}]}"#;
    assert_eq!(listed(Family::Openai, openai), ["gpt-a", "gpt-b"]);
    let anthropic = br#"{"data":[{"id":"claude-a"}],"has_more":false}"#;
    assert_eq!(listed(Family::Anthropic, anthropic), ["claude-a"]);
    let gemini = br#"{"models":[{"name":"models/gemini-a"},{"name":"tunedModels/t"}]}"#;
    assert_eq!(
        listed(Family::Gemini, gemini),
        ["gemini-a", "tunedModels/t"]
    );
    assert_eq!(listed(Family::Openai, b"not json"), Vec::<String>::new());
    assert_eq!(listed(Family::Gemini, openai), Vec::<String>::new());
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
