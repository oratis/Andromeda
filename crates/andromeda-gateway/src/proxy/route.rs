//! G2 and G5 (T05 §4.6.1, §4.6.4): from the request target to the provider,
//! its family and an allowed route, before anything is read from the body.

use andromeda_core::ProviderId;

use super::refusal::Refusal;
use crate::registry::{CompiledProviders, Family, Provider};

/// Longest `{model}` path segment.
const MODEL_SEGMENT_BYTES: usize = 128;

/// Which provider a request goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderRef {
    Fixed(ProviderId),
    /// `/compat/_auto/…`: chosen from the body's `model` (G7).
    Auto,
}

/// What the gateway counts a route as (T05 §4.6.4): model calls count
/// against `requests` and token budgets; auxiliary requests do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    ModelCall,
    Auxiliary,
}

/// An allowed request target. Its `Debug` hides `query_key`, which is a
/// gateway token.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    pub provider: ProviderRef,
    pub family: Family,
    pub method: Method,
    /// The path after the gateway prefix, starting with `/`.
    pub suffix: String,
    /// The family route it matched, as in [`Family::routes`].
    pub route: &'static str,
    pub kind: RouteKind,
    /// The model named in the path (Gemini, `GET …/models/{model}`).
    pub path_model: Option<String>,
    /// Gemini's `streamGenerateContent`.
    pub path_stream: bool,
    /// The query to forward: the allowed parameters, without `key`.
    pub query: Option<String>,
    /// Gemini's `key` query parameter, removed from the forwarded query.
    pub query_key: Option<String>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Target")
            .field("provider", &self.provider)
            .field("family", &self.family)
            .field("method", &self.method)
            .field("suffix", &self.suffix)
            .field("route", &self.route)
            .field("kind", &self.kind)
            .field("path_model", &self.path_model)
            .field("path_stream", &self.path_stream)
            .field("query", &self.query)
            .field("query_key", &self.query_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

impl Method {
    fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// Parses `method` and `path_and_query` (G2, G5). The provider of a fixed
/// prefix must exist in `providers`; `_auto` is resolved later.
///
/// # Errors
/// 400 `bad_request` for a non-canonical path, a method the route does not
/// take, or a query parameter outside the family's whitelist; 404
/// `not_found` for any other path; 422 `provider_unknown` for a provider
/// that is not registered.
pub fn parse_target(
    method: &str,
    path_and_query: &str,
    providers: &CompiledProviders,
) -> Result<Target, Refusal> {
    let (path, query) = path_and_query
        .split_once('?')
        .map_or((path_and_query, None), |(path, query)| (path, Some(query)));
    check_canonical(path)?;
    if let Some(query) = query {
        check_canonical_query(query)?;
    }
    let (provider, family, suffix) = split_prefix(path, providers)?;
    let method = match method {
        "GET" => Method::Get,
        "POST" => Method::Post,
        _ => {
            return Err(Refusal::bad_request(
                "method",
                format!("method {method} is not allowed"),
            ));
        }
    };
    let allowed_paths = match &provider {
        ProviderRef::Fixed(id) => providers.get(id).and_then(|p| p.paths.as_ref()),
        ProviderRef::Auto => None,
    };
    let (route, path_model) = match_route(family, method, suffix, allowed_paths)?;
    let (query, query_key) = filter_query(family, query)?;
    let kind = if method == Method::Post
        && !route.ends_with("count_tokens")
        && !route.ends_with(":countTokens")
    {
        RouteKind::ModelCall
    } else {
        RouteKind::Auxiliary
    };
    Ok(Target {
        provider,
        family,
        method,
        suffix: suffix.to_owned(),
        route,
        kind,
        path_model,
        path_stream: route.ends_with(":streamGenerateContent"),
        query,
        query_key,
    })
}

/// G2: canonical ASCII only (T05 §4.6.1).
fn check_canonical(path: &str) -> Result<(), Refusal> {
    let lower = path.to_ascii_lowercase();
    let bad = !path.is_ascii()
        || !path.starts_with('/')
        || path.contains("..")
        || path.contains("//")
        || path.contains('\\')
        || lower.contains("%2f")
        || lower.contains("%2e")
        || lower.contains("%5c")
        || path
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ');
    if bad {
        return Err(Refusal::bad_request(
            "path",
            "the path must be canonical ASCII (no .., //, \\ or encoded / and .)",
        ));
    }
    Ok(())
}

fn check_canonical_query(query: &str) -> Result<(), Refusal> {
    if !query.is_ascii()
        || query
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(Refusal::bad_request("query", "the query must be ASCII"));
    }
    Ok(())
}

/// The family a path's prefix names, before anything else is checked: a
/// refusal of the rest (method, route, query, an unknown `/compat/` id)
/// then takes that family's error shape (#207 review). `/compat/` is
/// `OpenAI`'s.
#[must_use]
pub fn family_of(path: &str) -> Option<Family> {
    [
        ("/anthropic/", Family::Anthropic),
        ("/openai/", Family::Openai),
        ("/gemini/", Family::Gemini),
        ("/compat/", Family::Openai),
    ]
    .into_iter()
    .find(|(prefix, _)| path.starts_with(prefix))
    .map(|(_, family)| family)
}

fn split_prefix<'a>(
    path: &'a str,
    providers: &CompiledProviders,
) -> Result<(ProviderRef, Family, &'a str), Refusal> {
    for (name, family) in [
        ("anthropic", Family::Anthropic),
        ("openai", Family::Openai),
        ("gemini", Family::Gemini),
    ] {
        let Some(suffix) = path
            .strip_prefix('/')
            .and_then(|rest| rest.strip_prefix(name))
            .filter(|suffix| suffix.starts_with('/'))
        else {
            continue;
        };
        let id = ProviderId::new(name).expect("built-in provider ids are valid");
        provider(providers, &id)?;
        return Ok((ProviderRef::Fixed(id), family, suffix));
    }
    let Some(rest) = path.strip_prefix("/compat/") else {
        return Err(Refusal::not_found("no such gateway path"));
    };
    let Some((id, _)) = rest.split_once('/') else {
        return Err(Refusal::not_found("no such gateway path"));
    };
    let suffix = &rest[id.len()..];
    if id == "_auto" {
        return Ok((ProviderRef::Auto, Family::Openai, suffix));
    }
    let Ok(id) = ProviderId::new(id) else {
        return Err(Refusal::not_found("no such gateway path"));
    };
    let provider = provider(providers, &id)?;
    if provider.family != Family::Openai {
        return Err(Refusal::not_found(format!(
            "provider {id} speaks the {} protocol; use its own prefix",
            provider.family.as_str()
        )));
    }
    Ok((ProviderRef::Fixed(id), Family::Openai, suffix))
}

pub(crate) fn unknown_provider(id: &str) -> Refusal {
    Refusal::new(
        422,
        "provider_unknown",
        format!("provider {id} is not registered"),
    )
}

/// G5: the suffix against the family's routes, narrowed by the provider's
/// `paths`. Returns the route and the `{model}` segment, if any.
fn match_route(
    family: Family,
    method: Method,
    suffix: &str,
    allowed: Option<&std::collections::BTreeSet<&'static str>>,
) -> Result<(&'static str, Option<String>), Refusal> {
    let mut other_method = false;
    for route in family.routes() {
        let (route_method, template) = route.split_once(' ').expect("METHOD path");
        let model = match match_template(template, suffix) {
            Matched::No => continue,
            Matched::Plain => None,
            Matched::Model(model) => Some(model),
        };
        if allowed.is_some_and(|paths| !paths.contains(route)) {
            continue;
        }
        if route_method != method.as_str() {
            other_method = true;
            continue;
        }
        return Ok((route, model));
    }
    if other_method {
        return Err(Refusal::bad_request(
            "method",
            format!("{suffix} does not take {}", method.as_str()),
        ));
    }
    Err(Refusal::not_found(format!(
        "{suffix} is not a {} model route",
        family.as_str()
    )))
}

enum Matched {
    No,
    /// A template without `{model}`.
    Plain,
    Model(String),
}

/// Matches `suffix` against `template`, where `{model}` is one segment of
/// `[A-Za-z0-9._-]`, at most 128 bytes, and not `.` (`..` never reaches
/// here, G2).
fn match_template(template: &str, suffix: &str) -> Matched {
    let Some((head, tail)) = template.split_once("{model}") else {
        return if template == suffix {
            Matched::Plain
        } else {
            Matched::No
        };
    };
    let Some(model) = suffix
        .strip_prefix(head)
        .and_then(|rest| rest.strip_suffix(tail))
    else {
        return Matched::No;
    };
    let valid = !model.is_empty()
        && model.len() <= MODEL_SEGMENT_BYTES
        && model != "."
        && model
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if valid {
        Matched::Model(model.to_owned())
    } else {
        Matched::No
    }
}

/// The query parameters a family allows (T05 §4.6.4): Anthropic `beta=true`,
/// Gemini `alt=sse`, and Gemini's `key`, which is taken out. Repeating a
/// parameter is refused, so the gateway and the upstream cannot read
/// different values.
fn filter_query(
    family: Family,
    query: Option<&str>,
) -> Result<(Option<String>, Option<String>), Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok((None, None));
    };
    let mut kept = Vec::new();
    let mut key = None;
    let mut seen = std::collections::BTreeSet::new();
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if !seen.insert(name) {
            return Err(Refusal::bad_request(
                "query",
                format!("query parameter {name} is repeated"),
            ));
        }
        match (family, name, value) {
            (Family::Anthropic, "beta", "true") | (Family::Gemini, "alt", "sse") => {
                kept.push(pair);
            }
            (Family::Gemini, "key", value) => key = Some(value.to_owned()),
            _ => {
                return Err(Refusal::bad_request(
                    "query",
                    format!("query parameter {name} is not allowed"),
                ));
            }
        }
    }
    let kept = (!kept.is_empty()).then(|| kept.join("&"));
    Ok((kept, key))
}

/// G8: the provider, registered **and enabled**. A disabled provider is
/// unknown to clients, even with its key still stored (T05 §4.6.3), and
/// reads exactly like an unregistered one: this runs before G4, so the
/// difference would tell anyone without a token what is configured.
///
/// # Errors
/// 422 `provider_unknown`.
pub(crate) fn provider<'p>(
    providers: &'p CompiledProviders,
    id: &ProviderId,
) -> Result<&'p Provider, Refusal> {
    match providers.get(id) {
        Some(provider) if provider.enabled => Ok(provider),
        Some(_) | None => Err(unknown_provider(id.as_str())),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::registry::{BUILTIN_PROVIDERS, CompiledModels, compile_models};
    use crate::secrets::SecretIndex;

    pub(crate) fn builtin() -> CompiledModels {
        compile_models(BUILTIN_PROVIDERS, None, None, &SecretIndex::default())
            .unwrap()
            .0
    }

    fn parse(method: &str, target: &str) -> Result<Target, Refusal> {
        parse_target(method, target, builtin().providers())
    }

    #[test]
    fn each_prefix_names_its_provider_and_family() {
        let target = parse("POST", "/anthropic/v1/messages").unwrap();
        assert_eq!(
            (
                target.provider,
                target.family,
                target.suffix.as_str(),
                target.kind
            ),
            (
                ProviderRef::Fixed(ProviderId::new("anthropic").unwrap()),
                Family::Anthropic,
                "/v1/messages",
                RouteKind::ModelCall
            )
        );
        let target = parse("POST", "/compat/openrouter/chat/completions").unwrap();
        assert_eq!(
            target.provider,
            ProviderRef::Fixed(ProviderId::new("openrouter").unwrap())
        );
        assert_eq!(target.family, Family::Openai);
        assert_eq!(
            parse("POST", "/compat/_auto/chat/completions")
                .unwrap()
                .provider,
            ProviderRef::Auto
        );
        let gemini = parse(
            "POST",
            "/gemini/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&key=agw_x",
        )
        .unwrap();
        assert_eq!(gemini.path_model.as_deref(), Some("gemini-2.5-pro"));
        assert!(gemini.path_stream);
        assert_eq!(gemini.query.as_deref(), Some("alt=sse"), "key is taken out");
        assert_eq!(gemini.query_key.as_deref(), Some("agw_x"));
        assert_eq!(
            parse("POST", "/anthropic/v1/messages/count_tokens")
                .unwrap()
                .kind,
            RouteKind::Auxiliary
        );
        assert_eq!(
            parse("GET", "/openai/models").unwrap().kind,
            RouteKind::Auxiliary
        );
    }

    /// Adversarial (T05 §4.6.1): every non-canonical path is 400, before any
    /// prefix is looked at.
    #[test]
    fn non_canonical_paths_are_refused() {
        for path in [
            "/anthropic/v1/../v1/messages",
            "/anthropic//v1/messages",
            "/anthropic/v1\\messages",
            "/anthropic%2Fv1/messages",
            "/anthropic/v1/%2e%2e/admin",
            "/anthropic/v1/messages%5C",
            "/anthropic/v1/méssages",
            "anthropic/v1/messages",
        ] {
            let refusal = parse("POST", path).unwrap_err();
            assert_eq!(
                (refusal.status, refusal.reason),
                (400, Some("path")),
                "{path}"
            );
        }
    }

    /// Adversarial: only the family's model routes are reachable; files,
    /// batches, fine-tuning and everything else are 404.
    #[test]
    fn only_model_routes_are_reachable() {
        for (method, path) in [
            ("POST", "/openai/files"),
            ("POST", "/openai/batches"),
            ("POST", "/openai/fine_tuning/jobs"),
            ("POST", "/openai/v1/chat/completions"),
            ("POST", "/anthropic/v1/messages/batches"),
            ("GET", "/anthropic/v1/organizations"),
            ("POST", "/gemini/v1beta/files"),
            ("POST", "/gemini/v1beta/models/x:embedContent"),
            ("POST", "/elsewhere/v1/messages"),
            ("POST", "/compat/anthropic/chat/completions"),
            ("POST", "/compat/BAD/chat/completions"),
        ] {
            let refusal = parse(method, path).unwrap_err();
            assert_eq!(refusal.status, 404, "{method} {path}: {refusal:?}");
        }
        assert_eq!(
            parse("GET", "/openai/chat/completions").unwrap_err().status,
            400
        );
        assert_eq!(parse("DELETE", "/openai/models").unwrap_err().status, 400);
        let unknown = parse("POST", "/compat/nosuch/chat/completions").unwrap_err();
        assert_eq!((unknown.status, unknown.code), (422, "provider_unknown"));
    }

    #[test]
    fn model_segments_are_narrow() {
        for model in ["", ".", "a b", "x/y", &"m".repeat(129), "m;x"] {
            let path = format!("/gemini/v1beta/models/{model}:generateContent");
            assert!(parse("POST", &path).is_err(), "{model:?}");
        }
        assert!(parse("GET", &format!("/openai/models/{}", "m".repeat(128))).is_ok());
    }

    /// Adversarial (#180 review, G8): a disabled provider is unknown under
    /// its own prefix, under `/compat/`, and through `_auto`, even with its
    /// key stored.
    #[test]
    fn disabled_providers_are_unknown() {
        let models = compile_models(
            BUILTIN_PROVIDERS,
            Some("schema = 1\n[[provider]]\nid = \"anthropic\"\nenabled = false\n[[provider]]\nid = \"openrouter\"\nenabled = false\n"),
            None,
            &SecretIndex::default(),
        )
        .unwrap()
        .0;
        for (path, id) in [
            ("/anthropic/v1/messages", "anthropic"),
            ("/compat/openrouter/chat/completions", "openrouter"),
        ] {
            let refusal = parse_target("POST", path, models.providers()).unwrap_err();
            // Exactly an unregistered provider's answer: nothing tells them apart.
            assert_eq!(refusal, unknown_provider(id), "{path}");
        }
        let auto =
            parse_target("POST", "/compat/_auto/chat/completions", models.providers()).unwrap();
        for model in ["@openrouter/x", "@local/llama"] {
            let body = format!(r#"{{"model":"{model}"}}"#).into_bytes();
            let refusal = super::super::body::prepare(&auto, body, models.providers()).unwrap_err();
            assert_eq!(refusal.code, "provider_unknown", "{model}");
        }
    }

    /// #180 review: `Debug` never shows Gemini's `key` (a gateway token).
    #[test]
    fn the_query_key_is_not_printed() {
        let target = parse(
            "POST",
            "/gemini/v1beta/models/m:generateContent?key=agw_secret_token",
        )
        .unwrap();
        let printed = format!("{target:?}");
        assert!(!printed.contains("agw_secret_token"), "{printed}");
        assert!(printed.contains("<redacted>"));
    }

    /// Adversarial: only `beta=true` (Anthropic) and `alt=sse` / `key`
    /// (Gemini) pass; repeats are refused so no two readers disagree.
    #[test]
    fn query_parameters_are_whitelisted() {
        assert_eq!(
            parse("POST", "/anthropic/v1/messages?beta=true")
                .unwrap()
                .query
                .as_deref(),
            Some("beta=true")
        );
        for target in [
            "/anthropic/v1/messages?beta=false",
            "/anthropic/v1/messages?x=1",
            "/openai/chat/completions?api-version=1",
            "/gemini/v1beta/models/m:generateContent?alt=json",
            "/gemini/v1beta/models/m:generateContent?key=a&key=b",
            "/gemini/v1beta/models/m:generateContent?alt=sse&alt=sse",
        ] {
            let refusal = parse("POST", target).unwrap_err();
            assert_eq!(
                (refusal.status, refusal.reason),
                (400, Some("query")),
                "{target}"
            );
        }
    }
}
