//! Header rewriting (T05 §4.6.5). The upstream request is built from an
//! allowlist of the client's headers plus what the gateway sets; nothing
//! else of the client's reaches the provider, its token in particular.

use http::header::{self, HeaderMap, HeaderName, HeaderValue};

use crate::registry::Provider;
use crate::registry::url::Scheme;

/// Client headers forwarded as they are.
const FORWARDED: [&str; 6] = [
    "content-type",
    "accept",
    "user-agent",
    "anthropic-version",
    "anthropic-beta",
    "x-goog-api-client",
];
/// Forwarded by prefix (the `OpenAI` and Anthropic SDKs' telemetry headers).
const FORWARDED_PREFIX: &str = "x-stainless-";

/// Response headers never passed to the client: hop-by-hop ones, and ones
/// that would let the provider steer the client (cookies, redirects, HSTS,
/// alternative services).
const DROPPED_RESPONSE: [&str; 13] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "set-cookie",
    "alt-svc",
    "strict-transport-security",
    "location",
];

/// The request headers for `provider`, with `secret` injected through its
/// auth template.
///
/// # Errors
/// A message when the secret or an `extra_headers` value cannot be a header
/// value (only visible ASCII is accepted, so no header can be injected).
pub fn request_headers(
    inbound: &HeaderMap,
    provider: &Provider,
    secret: Option<&[u8]>,
) -> Result<HeaderMap, String> {
    let mut out = HeaderMap::new();
    for (name, value) in inbound {
        let text = name.as_str();
        if FORWARDED.contains(&text) || text.starts_with(FORWARDED_PREFIX) {
            out.append(name.clone(), value.clone());
        }
    }
    let base = &provider.base_url;
    let default_port = match base.scheme {
        Scheme::Https => 443,
        Scheme::Http => 80,
    };
    let host = if base.port == default_port {
        base.host.to_string()
    } else {
        format!("{}:{}", base.host, base.port)
    };
    out.insert(
        header::HOST,
        HeaderValue::from_str(&host).map_err(|_| "bad host".to_owned())?,
    );
    // Usage is read from the body on the way through (T05 §4.8.1).
    out.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    for (name, value) in &provider.extra_headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| format!("extra header name {name:?}"))?;
        let value = visible(value.as_bytes()).ok_or_else(|| format!("extra header {name}"))?;
        out.insert(name, value);
    }
    if let (Some(auth), Some(secret)) = (&provider.auth, secret) {
        let mut bytes = Vec::with_capacity(auth.prefix.len() + secret.len() + auth.suffix.len());
        bytes.extend_from_slice(auth.prefix.as_bytes());
        bytes.extend_from_slice(secret);
        bytes.extend_from_slice(auth.suffix.as_bytes());
        let mut value = visible(&bytes).ok_or("the stored key is not visible ASCII")?;
        value.set_sensitive(true);
        let name = HeaderName::from_bytes(auth.header.as_bytes())
            .map_err(|_| "bad auth header name".to_owned())?;
        out.insert(name, value);
    }
    Ok(out)
}

/// Visible ASCII and spaces only: no CR, LF or other control byte can reach
/// the wire.
fn visible(bytes: &[u8]) -> Option<HeaderValue> {
    bytes
        .iter()
        .all(|byte| (0x20..=0x7e).contains(byte))
        .then(|| HeaderValue::from_bytes(bytes).ok())
        .flatten()
}

/// The provider's response headers without the dropped ones, nor any the
/// provider's `connection` header names (hop-by-hop by declaration).
#[must_use]
pub fn response_headers(upstream: &HeaderMap) -> HeaderMap {
    let declared: Vec<String> = upstream
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    let mut out = HeaderMap::new();
    for (name, value) in upstream {
        let name_text = name.as_str();
        if !DROPPED_RESPONSE.contains(&name_text) && !declared.iter().any(|d| d == name_text) {
            out.append(name.clone(), value.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::route::tests::builtin;

    fn provider(id: &str) -> Provider {
        builtin()
            .providers()
            .get(&andromeda_core::ProviderId::new(id).unwrap())
            .unwrap()
            .clone()
    }

    /// Adversarial (T05 §4.6.5): the client's credentials, cookies and
    /// forwarding headers never reach the provider; the stored key does,
    /// through the provider's template, marked sensitive.
    #[test]
    fn only_allowed_headers_reach_the_provider() {
        let mut inbound = HeaderMap::new();
        for (name, value) in [
            ("authorization", "Bearer agw_token"),
            ("x-api-key", "agw_token"),
            ("x-goog-api-key", "agw_token"),
            ("cookie", "a=b"),
            ("x-andromeda-session", "s"),
            ("forwarded", "for=1.2.3.4"),
            ("x-forwarded-for", "1.2.3.4"),
            ("via", "1.1 x"),
            ("expect", "100-continue"),
            ("openai-organization", "org"),
            ("host", "evil.example"),
            ("content-type", "application/json"),
            ("anthropic-version", "2023-06-01"),
            ("x-stainless-lang", "js"),
        ] {
            inbound.append(name, HeaderValue::from_static(value));
        }
        let anthropic = provider("anthropic");
        let out = request_headers(&inbound, &anthropic, Some(b"sk-ant-real")).unwrap();
        let mut names: Vec<&str> = out.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "accept-encoding",
                "anthropic-version",
                "content-type",
                "host",
                "x-api-key",
                "x-stainless-lang"
            ]
        );
        assert_eq!(out["host"], "api.anthropic.com");
        assert_eq!(out["x-api-key"], "sk-ant-real");
        assert!(out["x-api-key"].is_sensitive());
        let openai = request_headers(&inbound, &provider("openai"), Some(b"sk-real")).unwrap();
        assert_eq!(openai["authorization"], "Bearer sk-real");
        assert!(openai.get("x-api-key").is_none());
    }

    #[test]
    fn a_key_that_could_inject_a_header_is_refused() {
        let anthropic = provider("anthropic");
        for key in [&b"sk\r\nx-evil: 1"[..], b"sk\x00", "sk-é".as_bytes()] {
            assert!(request_headers(&HeaderMap::new(), &anthropic, Some(key)).is_err());
        }
    }

    #[test]
    fn steering_response_headers_are_dropped() {
        let mut upstream = HeaderMap::new();
        for (name, value) in [
            ("set-cookie", "a=b"),
            ("location", "https://evil.example"),
            ("alt-svc", "h3=\":443\""),
            ("strict-transport-security", "max-age=1"),
            ("connection", "close"),
            ("transfer-encoding", "chunked"),
            ("content-type", "text/event-stream"),
            ("request-id", "req_1"),
            ("connection", "x-internal-route"),
            ("x-internal-route", "pod-7"),
        ] {
            upstream.append(name, HeaderValue::from_static(value));
        }
        let out = response_headers(&upstream);
        let mut names: Vec<&str> = out.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["content-type", "request-id"]);
    }
}
