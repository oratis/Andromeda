//! G6 and G7 (T05 §4.6.3, §4.6.4): the request body. The top level is read
//! as ordered raw members with duplicate keys refused, and so is a key that
//! a parser which ignores case would take for one the gateway reads, so the
//! gateway and the upstream can never read different `model` or `stream`
//! values, and an `_auto` rewrite changes only the bytes of `model`.

use std::fmt;

use andromeda_core::ProviderId;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;

use super::refusal::Refusal;
use super::route::{Method, ProviderRef, Target, provider as enabled_provider, unknown_provider};
use crate::registry::{CompiledProviders, Family, names_preset};

/// The top-level keys the gateway reads, of any family.
const READ: [&str; 10] = [
    "model",
    "messages",
    "tools",
    "stream",
    "stream_options",
    "max_tokens",
    "max_completion_tokens",
    "n",
    "generationConfig",
    "generation_config",
];
/// The top-level keys that let a model other than `model` answer, or run
/// beside it, on the provider's side: `models`, `plugins` and `preset`
/// (`OpenRouter`), `fallbacks` (Anthropic and `OpenRouter`). G11 admits one
/// model and G16 prices one, so no request may carry them.
const OTHER_MODELS: [&str; 4] = ["models", "fallbacks", "plugins", "preset"];
/// The start of the `type` of a tool that the provider runs with another
/// model: Anthropic's advisor (`advisor_20260301`), and what `OpenRouter`
/// runs itself (`openrouter:advisor`), which has short names too.
const OTHER_MODEL_TOOLS: [&str; 5] = [
    "advisor",
    "openrouter:",
    "fusion",
    "subagent",
    "image_generation",
];
/// The tool types an `OpenAI`-family request may name: the caller's own
/// (`function`, `custom`), `Moonshot`'s `builtin_function`, and searches
/// ([`SEARCH_TOOLS`]). Chat completions know few, so others are refused
/// rather than guessed at: a provider may run a model for them.
const OPENAI_TOOLS: [&str; 3] = ["function", "custom", "builtin_function"];
/// The start of the search tools' types (`web_search_preview`).
const SEARCH_TOOLS: &str = "web_search";
/// The keys it reads in `stream_options`.
const READ_IN_STREAM_OPTIONS: [&str; 1] = ["include_usage"];
/// The keys it reads in `generationConfig`.
const READ_IN_GENERATION_CONFIG: [&str; 4] = [
    "maxOutputTokens",
    "max_output_tokens",
    "candidateCount",
    "candidate_count",
];

/// The provider `_auto` uses for a model without `@<id>/` (T05 §4.6.1).
const AUTO_DEFAULT: &str = "openai";

/// G6: a POST must say `application/json` (parameters such as `charset`
/// allowed); a GET carries no body.
///
/// # Errors
/// 400 `bad_request`.
pub fn check_content_type(method: Method, content_type: Option<&str>) -> Result<(), Refusal> {
    if method == Method::Get {
        return Ok(());
    }
    let essence = content_type
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    if essence.is_some_and(|essence| essence.eq_ignore_ascii_case("application/json")) {
        Ok(())
    } else {
        Err(Refusal::bad_request(
            "content_type",
            "a POST must be content-type: application/json",
        ))
    }
}

/// A request after G7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub provider: ProviderId,
    pub family: Family,
    /// The model the upstream sees (after an `_auto` rewrite).
    pub model: Option<String>,
    pub stream: bool,
    /// The body to forward: the original bytes, or with only `model`
    /// rewritten.
    pub body: Vec<u8>,
    /// What the body asks for at most, for the usage estimate.
    pub limits: OutputLimits,
}

/// What a request body asks for at most (T05 §4.8.1): the estimate of a
/// response whose usage is missing charges this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputLimits {
    /// The output limit per answer, if the body names one.
    pub max_output: Option<u64>,
    /// How many answers it asks for (`n`, `candidateCount`); at least 1.
    pub choices: u64,
}

impl Default for OutputLimits {
    fn default() -> Self {
        Self {
            max_output: None,
            choices: 1,
        }
    }
}

/// G7 for `target` and its `body` (G8's registry check included).
///
/// # Errors
/// 400 `bad_request` for a body that is not one JSON object, has a duplicate
/// key or one that differs only in case from a key the gateway reads, lacks
/// a string `model` where one is needed, could be answered by another model
/// too ([`one_model`]), has a non-boolean `stream`, or streams an
/// OpenAI-family provider that needs usage without
/// `stream_options.include_usage: true`; 422 `provider_unknown` for an
/// `_auto` provider that is not registered.
pub fn prepare(
    target: &Target,
    body: Vec<u8>,
    providers: &CompiledProviders,
) -> Result<Prepared, Refusal> {
    if target.method == Method::Get {
        if !body.is_empty() {
            return Err(Refusal::bad_request("body", "a GET carries no body"));
        }
        let ProviderRef::Fixed(provider) = target.provider.clone() else {
            return Err(Refusal::bad_request(
                "body",
                "_auto needs a model in the body",
            ));
        };
        return Ok(Prepared {
            provider,
            family: target.family,
            model: target.path_model.clone(),
            stream: false,
            body,
            limits: OutputLimits::default(),
        });
    }
    let members = top_level(&body)?;
    exact_keys(&members, &READ)?;
    one_model(target.family, &members)?;
    let field = |name: &str| {
        members
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, raw)| raw)
    };
    let stream = match field("stream") {
        None => target.path_stream,
        Some(raw) => match serde_json::from_str::<serde_json::Value>(raw.get()) {
            Ok(serde_json::Value::Bool(stream)) => stream || target.path_stream,
            Ok(serde_json::Value::Null) => target.path_stream,
            _ => return Err(Refusal::bad_request("stream", "stream must be a boolean")),
        },
    };
    let body_model = match field("model") {
        None => None,
        Some(raw) => Some(
            serde_json::from_str::<String>(raw.get())
                .map_err(|_| Refusal::bad_request("model", "model must be a string"))?,
        ),
    };
    let (provider, model, body) = match (&target.provider, target.family) {
        (ProviderRef::Auto, _) => {
            let model = body_model
                .ok_or_else(|| Refusal::bad_request("model", "the body names no model"))?;
            let (provider, upstream_model) = resolve_auto(&model, providers)?;
            let body = if upstream_model == model {
                body
            } else {
                rewrite_model(&members, &upstream_model)
            };
            (provider, Some(upstream_model), body)
        }
        (ProviderRef::Fixed(provider), Family::Gemini) => {
            (provider.clone(), target.path_model.clone(), body)
        }
        (ProviderRef::Fixed(provider), _) => {
            let model = body_model
                .ok_or_else(|| Refusal::bad_request("model", "the body names no model"))?;
            (provider.clone(), Some(model), body)
        }
    };
    // The preset form of `OTHER_MODELS`: `openai/gpt-5@preset/x`, which an
    // entry `openai/*` would admit.
    if let Some(model) = &model
        && names_preset(&fold(model))
    {
        return Err(Refusal::bad_request(
            "other_models",
            "a preset may let another model answer: name the model itself in \"model\"",
        ));
    }
    if target.family == Family::Openai
        && stream
        && providers
            .get(&provider)
            .is_some_and(|provider| provider.require_stream_usage)
        && !include_usage(field("stream_options").map(|raw| raw.get()))?
    {
        return Err(Refusal::bad_request(
            "include_usage",
            "a streamed request to this provider must set stream_options.include_usage: true",
        ));
    }
    let limits = output_limits(target.family, &members)?;
    Ok(Prepared {
        provider,
        family: target.family,
        model,
        stream,
        body,
        limits,
    })
}

/// Only the model G11 judges may answer: refuses the [`OTHER_MODELS`] keys
/// in any case (a `null` one asks for nothing) and the tools that run
/// another model ([`runs_no_model`]), in `tools` and, for Anthropic, in the
/// definitions a conversation adds later ([`added_tools`]).
///
/// # Errors
/// 400 `bad_request`: `other_models`; `tools` for tools that cannot be read
/// for certain.
fn one_model(family: Family, members: &[(String, Box<RawValue>)]) -> Result<(), Refusal> {
    for (key, value) in members {
        let folded = fold(key);
        if OTHER_MODELS.contains(&folded.as_str()) && value.get() != "null" {
            return Err(Refusal::bad_request(
                "other_models",
                format!("{key:?} would let another model answer: name one model in \"model\""),
            ));
        }
    }
    // Gemini has no tool that runs another model, and its tools no `type`.
    if family == Family::Gemini {
        return Ok(());
    }
    if let Some(tools) = member(members, "tools")
        && tools.get() != "null"
    {
        let tools: Vec<&RawValue> = serde_json::from_str(tools.get())
            .map_err(|_| Refusal::bad_request("tools", "tools must be a list"))?;
        for tool in tools {
            runs_no_model(family, tool)?;
        }
    }
    if family == Family::Anthropic
        && let Some(messages) = member(members, "messages")
    {
        added_tools(messages)?;
    }
    Ok(())
}

fn member<'a>(members: &'a [(String, Box<RawValue>)], name: &str) -> Option<&'a RawValue> {
    members
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, raw)| &**raw)
}

/// The members of `raw`, a part of the body that says what tools there are,
/// read as the top level is, so that the provider cannot read others.
///
/// # Errors
/// 400 `bad_request` (`tools`).
fn tool_members(raw: &RawValue, what: &str) -> Result<Vec<(String, Box<RawValue>)>, Refusal> {
    top_level(raw.get().as_bytes()).map_err(|_| {
        Refusal::bad_request(
            "tools",
            format!("{what} must be an object without repeated keys"),
        )
    })
}

/// One tool of a request: in the `OpenAI` family its `type` must be known
/// ([`OPENAI_TOOLS`]); in Anthropic's, which adds a type with every version
/// of a tool, it must not be one that runs another model
/// ([`OTHER_MODEL_TOOLS`]). Without a type it is the caller's own.
///
/// # Errors
/// 400 `bad_request` (`tools`, `other_models`).
fn runs_no_model(family: Family, tool: &RawValue) -> Result<(), Refusal> {
    let tool = tool_members(tool, "a tool")?;
    exact_keys(&tool, &["type"])?;
    let Some(kind) = member(&tool, "type") else {
        return Ok(());
    };
    let kind: Option<String> = serde_json::from_str(kind.get())
        .map_err(|_| Refusal::bad_request("tools", "a tool's type must be a string"))?;
    let Some(kind) = kind else {
        return Ok(());
    };
    let folded = fold(&kind);
    let known = match family {
        Family::Openai => OPENAI_TOOLS.contains(&kind.as_str()) || kind.starts_with(SEARCH_TOOLS),
        _ => !OTHER_MODEL_TOOLS
            .iter()
            .any(|start| folded.starts_with(start)),
    };
    if known {
        return Ok(());
    }
    Err(Refusal::bad_request(
        "other_models",
        format!("the provider may run another model for a tool of type {kind:?}"),
    ))
}

/// The tools that Anthropic `messages` define on the way (beta
/// `inline-tools`): [`runs_no_model`] for each `tool_addition` among the
/// content blocks, and among the `tool_changes` of a `compaction` block. An
/// object on the way there is read as the top level is; anything else
/// defines no tool, and is the provider's to judge.
///
/// # Errors
/// 400 `bad_request` (`tools`, `key_case`, `other_models`).
fn added_tools(messages: &RawValue) -> Result<(), Refusal> {
    fn list(raw: Option<&RawValue>) -> Vec<&RawValue> {
        raw.and_then(|raw| serde_json::from_str(raw.get()).ok())
            .unwrap_or_default()
    }
    fn block(raw: &RawValue, inner: bool) -> Result<(), Refusal> {
        if !raw.get().starts_with('{') {
            return Ok(());
        }
        let members = tool_members(raw, "a content block")?;
        exact_keys(&members, &["type", "tool", "tool_changes"])?;
        if let Some(tool) = member(&members, "tool")
            && tool.get().starts_with('{')
        {
            let tool = tool_members(tool, "a block's tool")?;
            exact_keys(&tool, &["definition"])?;
            if let Some(definition) = member(&tool, "definition")
                && definition.get() != "null"
            {
                runs_no_model(Family::Anthropic, definition)?;
            }
        }
        if !inner {
            for change in list(member(&members, "tool_changes")) {
                block(change, true)?;
            }
        }
        Ok(())
    }
    for message in list(Some(messages)) {
        if !message.get().starts_with('{') {
            continue;
        }
        let message = tool_members(message, "a message")?;
        exact_keys(&message, &["content"])?;
        for part in list(member(&message, "content")) {
            block(part, false)?;
        }
    }
    Ok(())
}

/// The output limit — `max_tokens` (Anthropic), the larger of
/// `max_completion_tokens` and `max_tokens` (`OpenAI`: a compatible
/// provider may honour either), `generationConfig.maxOutputTokens`
/// (Gemini, also spelled `generation_config.max_output_tokens`) — and the
/// number of answers (`n`, `generationConfig.candidateCount`).
///
/// # Errors
/// 400 `bad_request` (`output_limit`) for a limit that is not a whole
/// number ≥ 0, for a `generationConfig` that is not an object or repeats
/// a key, and for a Gemini field given in both spellings: the estimate
/// could not be trusted.
fn output_limits(
    family: Family,
    members: &[(String, Box<RawValue>)],
) -> Result<OutputLimits, Refusal> {
    fn find<'a>(members: &'a [(String, Box<RawValue>)], name: &str) -> Option<&'a RawValue> {
        members
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, raw)| &**raw)
    }
    fn unreadable(name: &str) -> Refusal {
        Refusal::bad_request("output_limit", format!("{name} must be a whole number"))
    }
    /// Google's JSON parser takes both spellings of a field (#196
    /// review): read either, refuse both, which could disagree.
    fn spelled<'a>(
        members: &'a [(String, Box<RawValue>)],
        camel: &str,
        snake: &str,
    ) -> Result<Option<&'a RawValue>, Refusal> {
        match (find(members, camel), find(members, snake)) {
            (Some(_), Some(_)) => Err(Refusal::bad_request(
                "output_limit",
                format!("{camel} is given twice, also as {snake}"),
            )),
            (camel, snake) => Ok(camel.or(snake)),
        }
    }
    let read = |members: &[(String, Box<RawValue>)], name: &str| {
        find(members, name)
            .map_or(Ok(None), |raw| whole_number(raw.get()))
            .map_err(|()| unreadable(name))
    };
    let (max_output, choices) = match family {
        Family::Anthropic => (read(members, "max_tokens")?, None),
        Family::Openai => {
            let tokens = read(members, "max_tokens")?;
            let completion = read(members, "max_completion_tokens")?;
            (tokens.max(completion), read(members, "n")?)
        }
        Family::Gemini => match spelled(members, "generationConfig", "generation_config")? {
            Some(raw) if raw.get().trim() != "null" => {
                let config = top_level(raw.get().as_bytes()).map_err(|_| {
                    Refusal::bad_request(
                        "output_limit",
                        "generationConfig must be an object without repeated keys",
                    )
                })?;
                exact_keys(&config, &READ_IN_GENERATION_CONFIG)?;
                let max = spelled(&config, "maxOutputTokens", "max_output_tokens")?;
                let count = spelled(&config, "candidateCount", "candidate_count")?;
                (
                    max.map_or(Ok(None), |raw| whole_number(raw.get()))
                        .map_err(|()| unreadable("maxOutputTokens"))?,
                    count
                        .map_or(Ok(None), |raw| whole_number(raw.get()))
                        .map_err(|()| unreadable("candidateCount"))?,
                )
            }
            _ => (None, None),
        },
    };
    Ok(OutputLimits {
        max_output,
        choices: choices.unwrap_or(1).max(1),
    })
}

/// A JSON whole number ≥ 0 (`64000.0` too; past `u64` saturates), or
/// `null`.
#[allow(
    clippy::float_cmp,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "an exact whole-number check of a finite, non-negative float below 2^64"
)]
fn whole_number(raw: &str) -> Result<Option<u64>, ()> {
    match serde_json::from_str::<serde_json::Value>(raw).map_err(|_| ())? {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(number) => match number.as_u64() {
            Some(whole) => Ok(Some(whole)),
            None => match number.as_f64() {
                Some(float) if float >= 18_446_744_073_709_551_615.0 => Ok(Some(u64::MAX)),
                Some(float) if float >= 0.0 && float.trunc() == float => Ok(Some(float as u64)),
                _ => Err(()),
            },
        },
        _ => Err(()),
    }
}

/// `_auto` (T05 §4.6.1): `@<id>/<model>` goes to `<id>` as `<model>`; a
/// model without `@` goes to `openai` unchanged. Only OpenAI-family
/// providers can be reached this way.
fn resolve_auto(
    model: &str,
    providers: &CompiledProviders,
) -> Result<(ProviderId, String), Refusal> {
    let (provider, upstream_model) = match model.strip_prefix('@') {
        Some(rest) => {
            let (id, model) = rest.split_once('/').ok_or_else(|| {
                Refusal::bad_request("model", "an @ model is @<provider>/<model>")
            })?;
            let id = ProviderId::new(id).map_err(|_| unknown_provider(id))?;
            (id, model.to_owned())
        }
        None => (
            ProviderId::new(AUTO_DEFAULT).expect("a valid id"),
            model.to_owned(),
        ),
    };
    if upstream_model.is_empty() {
        return Err(Refusal::bad_request("model", "the model name is empty"));
    }
    let registered = enabled_provider(providers, &provider)?;
    if registered.family != Family::Openai {
        return Err(Refusal::bad_request(
            "model",
            format!(
                "provider {provider} speaks the {} protocol; _auto is for OpenAI-style providers",
                registered.family.as_str()
            ),
        ));
    }
    Ok((provider, upstream_model))
}

/// `stream_options.include_usage`, refusing duplicate keys there too.
fn include_usage(raw: Option<&str>) -> Result<bool, Refusal> {
    let Some(raw) = raw else {
        return Ok(false);
    };
    let members = top_level(raw.as_bytes())
        .map_err(|_| Refusal::bad_request("include_usage", "stream_options must be an object"))?;
    exact_keys(&members, &READ_IN_STREAM_OPTIONS)?;
    Ok(members
        .iter()
        .find(|(key, _)| key == "include_usage")
        .is_some_and(|(_, value)| value.get().trim() == "true"))
}

/// Refuses a key that is one of `read` but for its case (`MODEL`), alone
/// or beside the real one. A provider whose parser ignores case (Go's
/// `encoding/json` does, and takes the last of `model` and `MODEL`) would
/// read a value the gateway did not check, route or price.
///
/// # Errors
/// 400 `bad_request` (`key_case`).
fn exact_keys(members: &[(String, Box<RawValue>)], read: &[&str]) -> Result<(), Refusal> {
    for (key, _) in members {
        if read.contains(&key.as_str()) {
            continue;
        }
        let folded = fold(key);
        if let Some(name) = read.iter().find(|name| fold(name) == folded) {
            return Err(Refusal::bad_request(
                "key_case",
                format!("the key {key:?} must be written {name:?}"),
            ));
        }
    }
    Ok(())
}

/// `key` without its case: upper case first, so that the letters whose
/// lower case is not ASCII but whose fold is (`ſ`, U+017F, is an `s`) meet
/// the plain ones; U+212A, the Kelvin sign, lowers to `k`.
fn fold(key: &str) -> String {
    key.chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

/// The members of a top-level JSON object, in order, values unparsed.
///
/// # Errors
/// 400 `bad_request` for anything but one object, or a duplicate key.
pub fn top_level(body: &[u8]) -> Result<Vec<(String, Box<RawValue>)>, Refusal> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let members = deserializer
        .deserialize_map(Members)
        .and_then(|members| deserializer.end().map(|()| members))
        .map_err(|error| {
            if error.to_string().starts_with(DUPLICATE) {
                Refusal::bad_request("duplicate_key", error.to_string())
            } else {
                Refusal::bad_request("json", format!("the body is not one JSON object: {error}"))
            }
        })?;
    Ok(members)
}

const DUPLICATE: &str = "duplicate key";

struct Members;

impl<'de> Visitor<'de> for Members {
    type Value = Vec<(String, Box<RawValue>)>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut members: Vec<(String, Box<RawValue>)> = Vec::new();
        // Linear in the number of keys: the body's size is the client's.
        let mut seen = std::collections::HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!("{DUPLICATE} {key:?}")));
            }
            let value: Box<RawValue> = map.next_value()?;
            members.push((key, value));
        }
        Ok(members)
    }
}

/// The object again, in the same order, with only `model`'s value
/// replaced; every other value keeps its bytes (T05 §4.6.4).
fn rewrite_model(members: &[(String, Box<RawValue>)], model: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(b'{');
    for (index, (key, value)) in members.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend(
            serde_json::to_string(key)
                .expect("a string serializes")
                .as_bytes(),
        );
        out.push(b':');
        if key == "model" {
            out.extend(
                serde_json::to_string(model)
                    .expect("a string serializes")
                    .as_bytes(),
            );
        } else {
            out.extend(value.get().as_bytes());
        }
    }
    out.push(b'}');
    out
}

#[cfg(test)]
mod tests {
    use super::super::route::parse_target;
    use super::super::route::tests::builtin;
    use super::*;

    fn run(method: &str, target: &str, body: &str) -> Result<Prepared, Refusal> {
        let models = builtin();
        let target = parse_target(method, target, models.providers()).unwrap();
        prepare(&target, body.as_bytes().to_vec(), models.providers())
    }

    #[test]
    fn the_model_and_stream_flag_are_read() {
        let prepared = run(
            "POST",
            "/anthropic/v1/messages",
            r#"{"model":"claude-sonnet-4-5","stream":true,"messages":[]}"#,
        )
        .unwrap();
        assert_eq!(prepared.model.as_deref(), Some("claude-sonnet-4-5"));
        assert!(prepared.stream);
        let gemini = run(
            "POST",
            "/gemini/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
            r#"{"contents":[]}"#,
        )
        .unwrap();
        assert_eq!(gemini.model.as_deref(), Some("gemini-2.5-pro"));
        assert!(gemini.stream);
    }

    /// Adversarial (G7): a duplicate key at the top level, or in
    /// `stream_options`, is refused, so the gateway and the upstream never
    /// read different values.
    #[test]
    fn duplicate_keys_are_refused() {
        for body in [
            r#"{"model":"gpt-5","model":"o3","messages":[]}"#,
            r#"{"model":"gpt-5","stream":false,"stream":true}"#,
            r#"{"model":"gpt-5","stream":true,"stream_options":{"include_usage":false,"include_usage":true}}"#,
        ] {
            let refusal = run("POST", "/openai/chat/completions", body).unwrap_err();
            assert_eq!(refusal.status, 400, "{body}");
            assert!(
                matches!(refusal.reason, Some("duplicate_key" | "include_usage")),
                "{body}: {refusal:?}"
            );
        }
    }

    /// Adversarial (G7): a key that a parser which ignores case takes for
    /// one the gateway reads is refused, beside the real key or alone, in
    /// the objects the gateway looks into too, Unicode's odd case pairs
    /// included (`ſ` is an `s`, the Kelvin sign a `k`).
    #[test]
    fn keys_that_differ_only_in_case_are_refused() {
        const CHAT: &str = "/openai/chat/completions";
        const MESSAGES: &str = "/anthropic/v1/messages";
        const GEMINI: &str = "/gemini/v1beta/models/gemini-2.5-pro:generateContent";
        for (target, body) in [
            (CHAT, r#"{"model":"gpt-5","MODEL":"o3"}"#),
            (CHAT, r#"{"Model":"o3","model":"gpt-5"}"#),
            (CHAT, r#"{"model":"gpt-5","Stream":true}"#),
            (CHAT, "{\"model\":\"gpt-5\",\"\u{17f}tream\":true}"),
            (CHAT, r#"{"model":"gpt-5","\u017Ftream":true}"#),
            (CHAT, "{\"model\":\"gpt-5\",\"max_to\u{212a}ens\":9}"),
            (CHAT, r#"{"model":"gpt-5","Max_Completion_Tokens":9}"#),
            (CHAT, r#"{"model":"gpt-5","N":9}"#),
            (CHAT, r#"{"model":"gpt-5","Stream_Options":{}}"#),
            (
                CHAT,
                r#"{"model":"gpt-5","stream":true,"stream_options":{"include_usage":true,"Include_Usage":false}}"#,
            ),
            (MESSAGES, r#"{"model":"claude-a","MAX_TOKENS":9}"#),
            (GEMINI, r#"{"GenerationConfig":{}}"#),
            (GEMINI, r#"{"generationConfig":{"MaxOutputTokens":9}}"#),
            (GEMINI, r#"{"generation_config":{"CANDIDATE_COUNT":9}}"#),
            (
                "/compat/_auto/chat/completions",
                r#"{"model":"gpt-5","MODEL":"@openrouter/x"}"#,
            ),
        ] {
            let refusal = run("POST", target, body).unwrap_err();
            assert_eq!(
                (refusal.status, refusal.reason),
                (400, Some("key_case")),
                "{body}: {refusal:?}"
            );
        }
        // Keys the gateway does not read are the provider's business.
        for (target, body) in [
            (CHAT, r#"{"model":"gpt-5","Temperature":1,"temperature":0}"#),
            (CHAT, r#"{"model":"gpt-5","modelss":["a"],"streams":1}"#),
            (GEMINI, r#"{"generationConfig":{"topK":1,"TopK":2}}"#),
        ] {
            assert!(run("POST", target, body).is_ok(), "{body}");
        }
    }

    /// A conversation that adds a tool on the way (Anthropic).
    fn added(definition: &str) -> String {
        format!(
            r#"{{"model":"m","messages":[{{"role":"user","content":"hi"}},{{"role":"system","content":[{{"type":"text","text":"t"}},{{"type":"tool_addition","tool":{{"type":"tool_definition","definition":{definition}}}}}]}}]}}"#
        )
    }

    /// Adversarial (G7, G11): the model that is admitted and priced is the
    /// only one that may answer. What names others for the provider to use
    /// is refused, in any case and any family, and so is a tool that runs
    /// one, wherever a request can define it.
    #[test]
    fn a_request_that_another_model_could_answer_is_refused() {
        const CHAT: &str = "/compat/openrouter/chat/completions";
        const AUTO: &str = "/compat/_auto/chat/completions";
        const MESSAGES: &str = "/anthropic/v1/messages";
        const GEMINI: &str = "/gemini/v1beta/models/gemini-2.5-pro:generateContent";
        for (target, body) in [
            (CHAT, r#"{"model":"m","models":["m","other"]}"#.to_owned()),
            (CHAT, r#"{"models":["other"],"model":"m"}"#.to_owned()),
            (CHAT, r#"{"model":"m","Models":["other"]}"#.to_owned()),
            (CHAT, "{\"model\":\"m\",\"model\u{17f}\":[\"other\"]}".to_owned()),
            (CHAT, r#"{"model":"m","mod\u0065ls":["other"]}"#.to_owned()),
            (CHAT, r#"{"model":"m","models":[]}"#.to_owned()),
            (CHAT, r#"{"model":"m","plugins":[{"id":"fusion"}]}"#.to_owned()),
            (CHAT, r#"{"model":"m","preset":"p"}"#.to_owned()),
            (CHAT, r#"{"model":"@preset/p"}"#.to_owned()),
            (CHAT, r#"{"model":"openai/gpt-5@Preset/p"}"#.to_owned()),
            (CHAT, r#"{"model":"openai/gpt-5@pre\u017fet/p"}"#.to_owned()),
            (AUTO, r#"{"model":"@openrouter/v/m@preset/p"}"#.to_owned()),
            (CHAT, r#"{"model":"m","fallbacks":["other"]}"#.to_owned()),
            (AUTO, r#"{"model":"@openrouter/m","models":["other"]}"#.to_owned()),
            (MESSAGES, r#"{"model":"m","fallbacks":"default"}"#.to_owned()),
            (MESSAGES, r#"{"model":"m","fallbacks":[{"model":"other"}]}"#.to_owned()),
            (GEMINI, r#"{"contents":[],"models":["other"]}"#.to_owned()),
            (
                CHAT,
                r#"{"model":"m","tools":[{"type":"function","function":{"name":"f"}},{"type":"openrouter:advisor"}]}"#
                    .to_owned(),
            ),
            (CHAT, r#"{"model":"m","tools":[{"type":"OpenRouter:fusion"}]}"#.to_owned()),
            (CHAT, r#"{"model":"m","tools":[{"type":"advisor"}]}"#.to_owned()),
            (CHAT, r#"{"model":"m","tools":[{"type":"image_generation"}]}"#.to_owned()),
            (CHAT, r#"{"model":"m","tools":[{"type":"Function"}]}"#.to_owned()),
            (MESSAGES, r#"{"model":"m","tools":[{"type":"subagent"}]}"#.to_owned()),
            (
                MESSAGES,
                r#"{"model":"m","tools":[{"type":"advisor_20260301","name":"advisor","model":"other"}]}"#
                    .to_owned(),
            ),
            (
                MESSAGES,
                r#"{"model":"m","tools":[{"name":"advisor","model":"other","type":"advis\u006fr_20260301"}]}"#
                    .to_owned(),
            ),
            (
                MESSAGES,
                added(r#"{"type":"advisor_20260301","name":"advisor","model":"other"}"#),
            ),
            (
                MESSAGES,
                r#"{"model":"m","messages":[{"role":"user","content":[{"type":"compaction","tool_changes":[{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"advisor_20260301"}}}]}]}]}"#
                    .to_owned(),
            ),
        ] {
            let refusal = run("POST", target, &body).unwrap_err();
            assert_eq!(
                (refusal.status, refusal.reason),
                (400, Some("other_models")),
                "{body}: {refusal:?}"
            );
        }
    }

    /// The other half: what two readers could read differently is refused
    /// too, and what asks for no other model passes with its bytes as sent.
    #[test]
    fn a_request_for_one_model_passes_when_it_can_be_read_for_certain() {
        const CHAT: &str = "/compat/openrouter/chat/completions";
        const MESSAGES: &str = "/anthropic/v1/messages";
        const GEMINI: &str = "/gemini/v1beta/models/gemini-2.5-pro:generateContent";
        // Two readers could take another type from these.
        for (body, reason) in [
            (
                r#"{"model":"m","tools":[{"type":"function","type":"openrouter:advisor"}]}"#,
                "tools",
            ),
            (
                r#"{"model":"m","tools":[{"type":["openrouter:advisor"]}]}"#,
                "tools",
            ),
            (
                r#"{"model":"m","tools":{"type":"openrouter:advisor"}}"#,
                "tools",
            ),
            (
                r#"{"model":"m","tools":[{"Type":"openrouter:advisor"}]}"#,
                "key_case",
            ),
            (r#"{"model":"m","TOOLS":[]}"#, "key_case"),
            (r#"{"model":"m","messages":[],"Messages":[]}"#, "key_case"),
        ] {
            let refusal = run("POST", CHAT, body).unwrap_err();
            assert_eq!(
                (refusal.status, refusal.reason),
                (400, Some(reason)),
                "{body}"
            );
        }
        // Nor may a repeated key hide a tool that a conversation adds.
        let hidden = r#"{"type":"advisor_20260301","name":"advisor","model":"other"}"#;
        let addition = format!(r#"{{"type":"tool_definition","definition":{hidden}}}"#);
        let block = format!(r#"{{"type":"tool_addition","tool":{addition}}}"#);
        for message in [
            format!(r#"{{"role":"system","content":"x","content":[{block}]}}"#),
            format!(
                r#"{{"role":"system","content":[{{"type":"text","type":"tool_addition","tool":{addition}}}]}}"#
            ),
            format!(
                r#"{{"role":"system","content":[{{"type":"tool_addition","tool":{{}},"tool":{addition}}}]}}"#
            ),
            format!(
                r#"{{"role":"system","content":[{{"type":"tool_addition","tool":{{"definition":{{}},"definition":{hidden}}}}}]}}"#
            ),
        ] {
            let body = format!(r#"{{"model":"m","messages":[{message}]}}"#);
            let refusal = run("POST", MESSAGES, &body).unwrap_err();
            assert_eq!(refusal.reason, Some("tools"), "{body}");
        }
        // What asks for no other model passes, bytes unchanged.
        for (target, body) in [
            (CHAT, r#"{"model":"m","models":null,"tools":null}"#.to_owned()),
            (
                CHAT,
                r#"{"model":"m","tools":[{"type":"function","function":{"name":"advisor_x","parameters":{"type":"advisor_y"}}}]}"#
                    .to_owned(),
            ),
            (
                MESSAGES,
                r#"{"model":"m","tools":[{"name":"advisor_x","input_schema":{}},{"type":null,"name":"y"},{"type":"web_search_20260318","name":"web_search"}]}"#
                    .to_owned(),
            ),
            (
                CHAT,
                r#"{"model":"m","tools":[{"type":"custom","custom":{"name":"c"}},{"type":"builtin_function","function":{"name":"$web_search"}},{"type":"web_search_preview"},{"function":{"name":"f"}}]}"#
                    .to_owned(),
            ),
            (MESSAGES, added(r#"{"name":"later","input_schema":{}}"#)),
            (MESSAGES, added("null")),
            // Shapes that are the provider's to judge.
            (
                MESSAGES,
                r#"{"model":"m","messages":["x",{"role":"user","content":"hi"},{"role":"user","content":["y",{"type":"tool_addition","tool":"z"},{"type":"tool_addition","tool":{"type":"tool_reference","name":"later"}}]}]}"#
                    .to_owned(),
            ),
            // What a tool was called with is text to the provider.
            (
                MESSAGES,
                r#"{"model":"m","messages":[{"role":"assistant","content":[{"type":"tool_use","input":{"type":"advisor_20260301","models":[]}}]}]}"#
                    .to_owned(),
            ),
            (GEMINI, r#"{"contents":[],"tools":[{"functionDeclarations":[]}]}"#.to_owned()),
            (GEMINI, r#"{"contents":[],"tools":{"functionDeclarations":[]}}"#.to_owned()),
        ] {
            let prepared = run("POST", target, &body).unwrap();
            assert_eq!(prepared.body, body.as_bytes());
        }
    }

    #[test]
    fn malformed_bodies_are_refused() {
        for body in [
            "",
            "[]",
            "{\"model\":\"gpt-5\"} trailing",
            "{\"model\":5}",
            "{\"messages\":[]}",
            "{\"model\":\"gpt-5\",\"stream\":\"yes\"}",
            "{\"model\":\"gpt-5\",",
        ] {
            assert_eq!(
                run("POST", "/openai/chat/completions", body)
                    .unwrap_err()
                    .status,
                400,
                "{body:?}"
            );
        }
        assert_eq!(
            run("GET", "/openai/models", "{}").unwrap_err().reason,
            Some("body")
        );
    }

    /// T05 §4.6.4: a streamed `OpenAI` request to a provider that needs usage
    /// must ask for it; `local` does not need it.
    #[test]
    fn streamed_openai_requests_must_include_usage() {
        let without = r#"{"model":"gpt-5","stream":true}"#;
        let refusal = run("POST", "/openai/chat/completions", without).unwrap_err();
        assert_eq!(refusal.reason, Some("include_usage"));
        let with = r#"{"model":"gpt-5","stream":true,"stream_options":{"include_usage":true}}"#;
        assert!(run("POST", "/openai/chat/completions", with).is_ok());
        // `local` (enabled here; it ships disabled) does not need usage.
        let models = crate::registry::compile_models(
            crate::registry::BUILTIN_PROVIDERS,
            Some("schema = 1\n[[provider]]\nid = \"local\"\nenabled = true\n"),
            None,
            &crate::secrets::SecretIndex::default(),
        )
        .unwrap()
        .0;
        let local =
            parse_target("POST", "/compat/local/chat/completions", models.providers()).unwrap();
        assert!(prepare(&local, without.as_bytes().to_vec(), models.providers()).is_ok());
        assert!(run("POST", "/openai/chat/completions", r#"{"model":"gpt-5"}"#).is_ok());
    }

    /// T05 §4.6.4: `_auto` changes only `model`; every other value keeps its
    /// bytes and the members keep their order.
    #[test]
    fn auto_rewrites_only_the_model() {
        let body = r#"{"messages":[{"role":"user","content":"hi é"}],"model":"@openrouter/anthropic/claude-sonnet-4.5","temperature":0.10}"#;
        let prepared = run("POST", "/compat/_auto/chat/completions", body).unwrap();
        assert_eq!(prepared.provider.as_str(), "openrouter");
        assert_eq!(
            prepared.model.as_deref(),
            Some("anthropic/claude-sonnet-4.5")
        );
        assert_eq!(
            String::from_utf8(prepared.body).unwrap(),
            r#"{"messages":[{"role":"user","content":"hi é"}],"model":"anthropic/claude-sonnet-4.5","temperature":0.10}"#
        );
        let plain = r#"{ "model" : "gpt-5" }"#;
        let prepared = run("POST", "/compat/_auto/chat/completions", plain).unwrap();
        assert_eq!(prepared.provider.as_str(), "openai");
        assert_eq!(prepared.body, plain.as_bytes(), "unchanged bytes");
        for (body, status) in [
            (r#"{"model":"@nosuch/m"}"#, 422),
            (r#"{"model":"@anthropic/claude"}"#, 400),
            (r#"{"model":"@openrouter"}"#, 400),
            (r#"{"model":"@openrouter/"}"#, 400),
        ] {
            assert_eq!(
                run("POST", "/compat/_auto/chat/completions", body)
                    .unwrap_err()
                    .status,
                status,
                "{body}"
            );
        }
    }

    #[test]
    fn a_post_must_be_json() {
        assert!(check_content_type(Method::Post, Some("application/json")).is_ok());
        assert!(check_content_type(Method::Post, Some("Application/JSON; charset=utf-8")).is_ok());
        for value in [None, Some("text/plain"), Some("application/jsonx")] {
            assert_eq!(
                check_content_type(Method::Post, value).unwrap_err().reason,
                Some("content_type")
            );
        }
        assert!(check_content_type(Method::Get, None).is_ok());
    }
}
