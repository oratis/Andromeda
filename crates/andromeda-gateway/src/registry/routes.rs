//! `models/routes.toml`: purpose → model, and the names LISA sees (T05 §4.5).
//!
//! LISA routes by two tiers only: strong (`LISA_MODEL`: chat, plan, execute)
//! and small (`LISA_MODEL_SMALL`: triage, classify, summarize, watch). So
//! `plan` and `execute` inherit `chat`, `summarize` inherits `triage`, and
//! writing a different model for them is a compile error rather than a route
//! that silently has no effect.

use std::collections::BTreeMap;

use andromeda_core::{ModelPurpose, ProviderId};
use serde::{Deserialize, Serialize};

use super::providers::{CompiledProviders, ModelPattern, Provider, valid_model_name};
use super::{Finding, Layer, ModelsError};
use crate::secrets::SecretIndex;

/// Current `schema` of `routes.toml`.
pub const ROUTES_SCHEMA: u32 = 1;

/// LISA's routing tier for a purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Strong,
    Small,
    /// Not injected into LISA (`embed`, `other`).
    None,
}

/// One effective route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub purpose: ModelPurpose,
    pub provider: ProviderId,
    pub model: String,
    /// The model name LISA must use to reach this route (T05 §4.5.3).
    pub lisa_model: String,
    pub tier: Tier,
    /// Not written in the file; inherited from `chat` or `triage`.
    pub inherited: bool,
}

/// A `[fallback]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackTarget {
    pub provider: ProviderId,
    pub model: String,
    pub lisa_model: String,
}

/// An `[[allow]]` entry: models LISA may use beyond the routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    pub provider: ProviderId,
    pub models: Vec<ModelPattern>,
}

/// The compiled routes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledRoutes {
    /// Effective routes in `ModelPurpose` order; purposes without a route
    /// are absent.
    pub routes: Vec<Route>,
    pub fallback: Vec<FallbackTarget>,
    pub allow: Vec<AllowEntry>,
}

impl CompiledRoutes {
    #[must_use]
    pub fn route(&self, purpose: ModelPurpose) -> Option<&Route> {
        self.routes.iter().find(|route| route.purpose == purpose)
    }

    /// The strong-tier route (`chat`).
    #[must_use]
    pub fn strong(&self) -> Option<&Route> {
        self.route(ModelPurpose::Chat)
    }

    /// The small-tier route (`triage`, which inherits `chat`).
    #[must_use]
    pub fn small(&self) -> Option<&Route> {
        self.route(ModelPurpose::Triage)
    }

    /// Whether no route, fallback or allow entry is configured: nothing is
    /// admitted without a session (§4.9 `no_routes`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty() && self.fallback.is_empty() && self.allow.is_empty()
    }

    /// Whether the route whitelist (the same set as [`Self::model_grants`])
    /// admits `model` of `provider`: G11 for a request without a session.
    #[must_use]
    pub fn admits(&self, provider: &ProviderId, model: &str) -> bool {
        self.routes
            .iter()
            .any(|route| route.provider == *provider && route.model == model)
            || self
                .fallback
                .iter()
                .any(|target| target.provider == *provider && target.model == model)
            || self.allow.iter().any(|entry| {
                entry.provider == *provider
                    && entry.models.iter().any(|pattern| pattern.matches(model))
            })
    }

    /// The model whitelist derived from the routes: routes ∪ fallback ∪ allow,
    /// grouped by provider in id order, entries in first-seen order. This is
    /// T02's `EnvelopeRequest.model_routes` and the unattributed-request
    /// whitelist (same source as T02 `@models`).
    #[must_use]
    pub fn model_grants(&self) -> Vec<(ProviderId, Vec<String>)> {
        let mut grants: BTreeMap<ProviderId, Vec<String>> = BTreeMap::new();
        let mut push = |provider: &ProviderId, model: &str| {
            let models = grants.entry(provider.clone()).or_default();
            if !models.iter().any(|existing| existing == model) {
                models.push(model.to_owned());
            }
        };
        for route in &self.routes {
            push(&route.provider, &route.model);
        }
        for target in &self.fallback {
            push(&target.provider, &target.model);
        }
        for entry in &self.allow {
            for pattern in &entry.models {
                push(&entry.provider, pattern.as_str());
            }
        }
        grants.into_iter().collect()
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoutesFile {
    schema: u32,
    #[serde(default)]
    routes: RawRoutes,
    #[serde(default)]
    fallback: RawFallback,
    #[serde(default)]
    allow: Vec<RawAllow>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    provider: ProviderId,
    model: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRoutes {
    chat: Option<RawTarget>,
    plan: Option<RawTarget>,
    execute: Option<RawTarget>,
    triage: Option<RawTarget>,
    summarize: Option<RawTarget>,
    embed: Option<RawTarget>,
    other: Option<RawTarget>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFallback {
    #[serde(default)]
    strong: Vec<RawTarget>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllow {
    provider: ProviderId,
    models: Vec<String>,
}

/// Compiles `routes.toml` against a compiled registry.
///
/// `None` means the file is absent, which compiles to no routes.
///
/// # Errors
/// Returns a [`ModelsError`] for syntax and schema errors, an unregistered or
/// disabled provider, a model the provider does not allow or that LISA cannot
/// be routed to, a `plan`/`execute` that differs from `chat`, a `summarize`
/// that differs from `triage`, or routes without `chat`.
pub fn compile_routes(
    text: Option<&str>,
    providers: &CompiledProviders,
    secrets: &SecretIndex,
) -> Result<(CompiledRoutes, Vec<Finding>), ModelsError> {
    let file: RoutesFile = match text {
        Some(text) => toml::from_str(text)
            .map_err(|error| ModelsError::new(Layer::Routes, "", error.message()))?,
        None => RoutesFile {
            schema: ROUTES_SCHEMA,
            ..RoutesFile::default()
        },
    };
    if file.schema != ROUTES_SCHEMA {
        return Err(ModelsError::new(
            Layer::Routes,
            "schema",
            format!(
                "unsupported schema {}; expected {ROUTES_SCHEMA}",
                file.schema
            ),
        ));
    }
    let raw = file.routes;
    let any_route = [
        &raw.plan,
        &raw.execute,
        &raw.triage,
        &raw.summarize,
        &raw.embed,
        &raw.other,
    ]
    .iter()
    .any(|target| target.is_some())
        || !file.fallback.strong.is_empty();
    let Some(chat) = raw.chat.clone() else {
        if any_route {
            return Err(ModelsError::new(
                Layer::Routes,
                "routes.chat",
                "is required once any route or fallback is set; it is LISA's strong tier \
                 (LISA_MODEL), and without it LISA uses its own default model, which the \
                 whitelist would refuse",
            ));
        }
        return finish(
            CompiledRoutes::default(),
            &file.fallback,
            file.allow,
            providers,
            secrets,
        );
    };

    let strong = resolve(&chat, "routes.chat", providers)?;
    let small = match &raw.triage {
        Some(target) => (resolve(target, "routes.triage", providers)?, false),
        None => (strong.clone(), true),
    };
    let mut routes = vec![route(ModelPurpose::Chat, &strong, Tier::Strong, false)];
    for (purpose, written, key) in [
        (ModelPurpose::Plan, &raw.plan, "routes.plan"),
        (ModelPurpose::Execute, &raw.execute, "routes.execute"),
    ] {
        same_as(written.as_ref(), &chat, key, "chat")?;
        routes.push(route(purpose, &strong, Tier::Strong, written.is_none()));
    }
    routes.push(route(ModelPurpose::Triage, &small.0, Tier::Small, small.1));
    // Without a triage route, summarize inherits chat (through triage).
    let (triage_target, small_base) = match raw.triage.clone() {
        Some(target) => (target, "triage"),
        None => (chat, "chat"),
    };
    same_as(
        raw.summarize.as_ref(),
        &triage_target,
        "routes.summarize",
        small_base,
    )?;
    routes.push(route(
        ModelPurpose::Summarize,
        &small.0,
        Tier::Small,
        raw.summarize.is_none(),
    ));
    for (purpose, written, key) in [
        (ModelPurpose::Embed, &raw.embed, "routes.embed"),
        (ModelPurpose::Other, &raw.other, "routes.other"),
    ] {
        if let Some(target) = written {
            let resolved = resolve(target, key, providers)?;
            routes.push(route(purpose, &resolved, Tier::None, false));
        }
    }
    finish(
        CompiledRoutes {
            routes,
            ..CompiledRoutes::default()
        },
        &file.fallback,
        file.allow,
        providers,
        secrets,
    )
}

fn finish(
    mut compiled: CompiledRoutes,
    fallback: &RawFallback,
    allow: Vec<RawAllow>,
    providers: &CompiledProviders,
    secrets: &SecretIndex,
) -> Result<(CompiledRoutes, Vec<Finding>), ModelsError> {
    for (index, target) in fallback.strong.iter().enumerate() {
        let resolved = resolve(target, &format!("fallback.strong[{index}]"), providers)?;
        compiled.fallback.push(FallbackTarget {
            provider: resolved.provider,
            model: resolved.model,
            lisa_model: resolved.lisa_model,
        });
    }
    let mut findings = Vec::new();
    for (index, entry) in allow.into_iter().enumerate() {
        let key = format!("allow[{index}]");
        let provider = enabled_provider(&entry.provider, &key, providers)?;
        if entry.models.is_empty() {
            return Err(ModelsError::new(
                Layer::Routes,
                &key,
                "models must not be empty",
            ));
        }
        let models = entry
            .models
            .iter()
            .map(|text| ModelPattern::parse(text))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|message| ModelsError::new(Layer::Routes, &key, message))?;
        // The gateway intersects with the provider's own whitelist (G11), so
        // a pattern outside it widens nothing; say so instead of silently
        // ignoring it.
        for pattern in &models {
            if !provider
                .models
                .iter()
                .any(|allowed| patterns_overlap(pattern, allowed))
            {
                findings.push(Finding {
                    code: "allow_ineffective".into(),
                    message: format!(
                        "{key}: {:?} matches no model that provider {} allows",
                        pattern.as_str(),
                        provider.id
                    ),
                });
            }
        }
        compiled.allow.push(AllowEntry {
            provider: entry.provider,
            models,
        });
    }

    let mut warned = Vec::new();
    for (provider, models) in compiled.model_grants() {
        for model in models.iter().filter(|model| names_preset(model)) {
            findings.push(Finding {
                code: "preset_refused".into(),
                message: format!(
                    "the gateway refuses every request for {model:?} of provider {provider}: \
                     a preset may let another model answer; name the model itself"
                ),
            });
        }
        let Some(secret) = providers.get(&provider).and_then(|p| p.secret.as_ref()) else {
            continue;
        };
        if !secrets.contains(secret) && !warned.contains(&provider) {
            findings.push(Finding {
                code: "secret_missing".into(),
                message: format!(
                    "provider {provider} has no key; run \"andromeda keys add {provider}\""
                ),
            });
            warned.push(provider);
        }
    }
    if compiled.route(ModelPurpose::Embed).is_some() {
        findings.push(Finding {
            code: "embed_not_routed".into(),
            message: "LISA's embedder only talks to a local Ollama directly; the embed route \
                      widens the model whitelist but is not injected (LISA keeps TF-IDF)"
                .into(),
        });
    }
    Ok((compiled, findings))
}

/// Whether `model` names an `OpenRouter` preset (`openai/gpt-5@preset/x`),
/// which may choose another model: the gateway refuses it (T05 §4.6, G7).
pub(crate) fn names_preset(model: &str) -> bool {
    model.to_ascii_lowercase().contains("@preset/")
}

/// Whether some model name matches both patterns.
fn patterns_overlap(a: &ModelPattern, b: &ModelPattern) -> bool {
    match (a.as_str().strip_suffix('*'), b.as_str().strip_suffix('*')) {
        (Some(x), Some(y)) => x.starts_with(y) || y.starts_with(x),
        (Some(prefix), None) => b.as_str().starts_with(prefix),
        (None, Some(prefix)) => a.as_str().starts_with(prefix),
        (None, None) => a == b,
    }
}

/// A validated target: provider, upstream model and the LISA-side name.
#[derive(Debug, Clone)]
struct Resolved {
    provider: ProviderId,
    model: String,
    lisa_model: String,
}

fn route(purpose: ModelPurpose, target: &Resolved, tier: Tier, inherited: bool) -> Route {
    Route {
        purpose,
        provider: target.provider.clone(),
        model: target.model.clone(),
        lisa_model: target.lisa_model.clone(),
        tier,
        inherited,
    }
}

fn same_as(
    written: Option<&RawTarget>,
    base: &RawTarget,
    key: &str,
    base_name: &str,
) -> Result<(), ModelsError> {
    if let Some(target) = written
        && (target.provider != base.provider || target.model != base.model)
    {
        return Err(ModelsError::new(
            Layer::Routes,
            key,
            format!(
                "must equal routes.{base_name}: LISA has only a strong and a small tier, so \
                 {key} cannot use a different model"
            ),
        ));
    }
    Ok(())
}

fn enabled_provider<'a>(
    id: &ProviderId,
    key: &str,
    providers: &'a CompiledProviders,
) -> Result<&'a Provider, ModelsError> {
    let provider = providers.get(id).ok_or_else(|| {
        ModelsError::new(
            Layer::Routes,
            key,
            format!("provider {:?} is not registered", id.as_str()),
        )
    })?;
    if !provider.enabled {
        return Err(ModelsError::new(
            Layer::Routes,
            key,
            format!("provider {:?} is disabled", id.as_str()),
        ));
    }
    Ok(provider)
}

fn resolve(
    target: &RawTarget,
    key: &str,
    providers: &CompiledProviders,
) -> Result<Resolved, ModelsError> {
    let provider = enabled_provider(&target.provider, key, providers)?;
    let model = &target.model;
    if !valid_model_name(model) {
        return Err(ModelsError::new(
            Layer::Routes,
            key,
            format!("{model:?} is not a model name"),
        ));
    }
    if !provider.allows_model(model) {
        return Err(ModelsError::new(
            Layer::Routes,
            key,
            format!(
                "model {model:?} is not in provider {:?}'s models",
                provider.id.as_str()
            ),
        ));
    }
    let lisa_model = lisa_model(&provider.id, model)
        .map_err(|message| ModelsError::new(Layer::Routes, key, message))?;
    Ok(Resolved {
        provider: provider.id.clone(),
        model: model.clone(),
        lisa_model,
    })
}

/// The model name LISA must be given so that its own prefix routing sends
/// the request to the right gateway path (T05 §4.5.3, T11 F16, F25).
///
/// # Errors
/// Returns why `model` cannot be routed for `provider`.
pub fn lisa_model(provider: &ProviderId, model: &str) -> Result<String, String> {
    match provider.as_str() {
        "anthropic" if model.starts_with("claude-") => Ok(model.to_owned()),
        "anthropic" => Err(format!(
            "LISA sends only claude-* models to ANTHROPIC_BASE_URL; {model:?} cannot be routed"
        )),
        // The gateway takes a Gemini model from the URL path, where only
        // [A-Za-z0-9._-] (≤ 128 bytes) is accepted (T05 §4.6.4).
        "gemini"
            if model.starts_with("gemini-")
                && model.len() <= 128
                && model
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)) =>
        {
            Ok(model.to_owned())
        }
        "gemini" => Err(format!(
            "LISA sends only gemini-* models to GEMINI_BASE_URL, and the gateway accepts only \
             [A-Za-z0-9._-] in a Gemini model path; {model:?} cannot be routed"
        )),
        "openai" if is_lisa_openai_prefix(model) => Ok(model.to_owned()),
        _ => Ok(format!("@{provider}/{model}")),
    }
}

/// LISA's built-in `OpenAI` prefixes (`detectProvider` in `registry.ts`).
fn is_lisa_openai_prefix(model: &str) -> bool {
    ["gpt-", "o1", "o3", "o4", "chatgpt-"]
        .iter()
        .any(|prefix| model.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{BUILTIN_PROVIDERS, compile_providers};
    use andromeda_core::SecretName;

    fn providers() -> CompiledProviders {
        compile_providers(BUILTIN_PROVIDERS, None).unwrap()
    }

    fn keys(names: &[&str]) -> SecretIndex {
        names
            .iter()
            .map(|name| SecretName::new(*name).unwrap())
            .collect()
    }

    fn compile(text: &str) -> Result<(CompiledRoutes, Vec<Finding>), ModelsError> {
        compile_routes(
            Some(&format!("schema = 1\n{text}")),
            &providers(),
            &keys(&["anthropic_api_key", "openrouter_api_key"]),
        )
    }

    fn error(text: &str) -> String {
        compile(text).unwrap_err().to_string()
    }

    fn id(text: &str) -> ProviderId {
        ProviderId::new(text).unwrap()
    }

    /// T05 §4.5.3, row by row.
    #[test]
    fn the_lisa_model_table_is_locked() {
        for (provider, model, expected) in [
            ("anthropic", "claude-sonnet-4-6", Ok("claude-sonnet-4-6")),
            ("anthropic", "sonnet", Err(())),
            ("gemini", "gemini-2.5-pro", Ok("gemini-2.5-pro")),
            ("gemini", "learnlm-1", Err(())),
            ("gemini", "gemini-a:b", Err(())),
            ("gemini", "gemini-a/b", Err(())),
            ("gemini", "gemini-a@b", Err(())),
            ("openai", "gpt-5", Ok("gpt-5")),
            ("openai", "o1", Ok("o1")),
            ("openai", "o3-mini", Ok("o3-mini")),
            ("openai", "o4-mini", Ok("o4-mini")),
            ("openai", "chatgpt-4o-latest", Ok("chatgpt-4o-latest")),
            ("openai", "davinci-002", Ok("@openai/davinci-002")),
            ("xai", "grok-4", Ok("@xai/grok-4")),
            ("moonshot", "kimi-k2", Ok("@moonshot/kimi-k2")),
            (
                "openrouter",
                "anthropic/claude-x:free",
                Ok("@openrouter/anthropic/claude-x:free"),
            ),
            ("local", "llama3", Ok("@local/llama3")),
        ] {
            let actual = lisa_model(&id(provider), model);
            match expected {
                Ok(name) => assert_eq!(actual.as_deref(), Ok(name), "{provider} {model}"),
                Err(()) => assert!(actual.is_err(), "{provider} {model}"),
            }
        }
    }

    #[test]
    fn an_absent_or_empty_file_has_no_routes() {
        let (routes, findings) = compile_routes(None, &providers(), &keys(&[])).unwrap();
        assert_eq!(routes, CompiledRoutes::default());
        assert_eq!(findings, Vec::new());
        let (routes, _) = compile("[routes]\n").unwrap();
        assert_eq!(routes.model_grants(), Vec::new());
    }

    /// The T05 §4.5.1 example: plan and execute inherit chat, summarize
    /// inherits triage.
    #[test]
    fn inheritance_follows_the_two_lisa_tiers() {
        let (routes, findings) = compile(
            "[routes]\nchat = { provider = \"anthropic\", model = \"claude-strong-1\" }\n\
             triage = { provider = \"anthropic\", model = \"claude-small-1\" }\n\
             [fallback]\nstrong = [{ provider = \"openrouter\", model = \"vendor/model\" }]\n\
             [[allow]]\nprovider = \"anthropic\"\nmodels = [\"claude-*\"]\n",
        )
        .unwrap();
        let summary: Vec<_> = routes
            .routes
            .iter()
            .map(|r| (r.purpose, r.model.as_str(), r.tier, r.inherited))
            .collect();
        assert_eq!(
            summary,
            [
                (ModelPurpose::Chat, "claude-strong-1", Tier::Strong, false),
                (ModelPurpose::Plan, "claude-strong-1", Tier::Strong, true),
                (ModelPurpose::Execute, "claude-strong-1", Tier::Strong, true),
                (ModelPurpose::Triage, "claude-small-1", Tier::Small, false),
                (ModelPurpose::Summarize, "claude-small-1", Tier::Small, true),
            ]
        );
        assert_eq!(routes.fallback[0].lisa_model, "@openrouter/vendor/model");
        assert_eq!(
            routes.model_grants(),
            vec![
                (
                    id("anthropic"),
                    vec![
                        "claude-strong-1".into(),
                        "claude-small-1".into(),
                        "claude-*".into()
                    ]
                ),
                (id("openrouter"), vec!["vendor/model".into()]),
            ]
        );
        assert_eq!(findings, Vec::new());
    }

    #[test]
    fn triage_inherits_chat_when_absent() {
        let (routes, _) =
            compile("[routes]\nchat = { provider = \"xai\", model = \"grok-4\" }\n").unwrap();
        let small = routes.small().unwrap();
        assert!(small.inherited);
        assert_eq!(small.lisa_model, "@xai/grok-4");
        assert_eq!(small.tier, Tier::Small);
    }

    #[test]
    fn plan_execute_and_summarize_cannot_diverge_from_their_tier() {
        let chat = "[routes]\nchat = { provider = \"anthropic\", model = \"claude-a\" }\n";
        compile(&format!(
            "{chat}plan = {{ provider = \"anthropic\", model = \"claude-a\" }}\n"
        ))
        .expect("plan equal to chat is allowed");
        for line in [
            "plan = { provider = \"anthropic\", model = \"claude-b\" }",
            "execute = { provider = \"openrouter\", model = \"claude-a\" }",
            "summarize = { provider = \"anthropic\", model = \"claude-b\" }",
        ] {
            let message = error(&format!("{chat}{line}\n"));
            assert!(
                message.contains("strong and a small tier"),
                "{line}: {message}"
            );
        }
        compile(&format!(
            "{chat}triage = {{ provider = \"anthropic\", model = \"claude-b\" }}\n\
             summarize = {{ provider = \"anthropic\", model = \"claude-b\" }}\n"
        ))
        .expect("summarize equal to triage is allowed");
    }

    #[test]
    fn targets_are_validated_against_the_registry() {
        for (line, needle) in [
            (
                "chat = { provider = \"nobody\", model = \"m\" }",
                "not registered",
            ),
            (
                "chat = { provider = \"local\", model = \"llama3\" }",
                "disabled",
            ),
            (
                "chat = { provider = \"gemini\", model = \"claude-x\" }",
                "models",
            ),
            (
                "chat = { provider = \"anthropic\", model = \"not claude\" }",
                "not a model name",
            ),
            (
                "chat = { provider = \"openai\", model = \"gpt-*\" }",
                "not a model name",
            ),
            (
                "triage = { provider = \"anthropic\", model = \"claude-a\" }",
                "routes.chat",
            ),
            (
                "chat = { provider = \"anthropic\", model = \"claude-a\", note = \"x\" }",
                "unknown",
            ),
            (
                "chit = { provider = \"anthropic\", model = \"claude-a\" }",
                "unknown",
            ),
        ] {
            let message = error(&format!("[routes]\n{line}\n"));
            assert!(message.contains(needle), "{line}: {message}");
            assert!(message.starts_with("models/routes.toml"), "{message}");
        }
        assert!(error("[[allow]]\nprovider = \"local\"\nmodels = [\"x\"]\n").contains("disabled"));
        assert!(error("[[allow]]\nprovider = \"openai\"\nmodels = []\n").contains("empty"));
        assert!(compile_routes(Some("schema = 2\n"), &providers(), &keys(&[])).is_err());
    }

    #[test]
    fn missing_keys_and_embed_routes_are_warnings() {
        let (routes, findings) = compile(
            "[routes]\nchat = { provider = \"anthropic\", model = \"claude-a\" }\n\
             embed = { provider = \"openai\", model = \"text-embedding-3-small\" }\n\
             other = { provider = \"xai\", model = \"grok-4\" }\n",
        )
        .unwrap();
        let codes: Vec<_> = findings.iter().map(|f| f.code.as_str()).collect();
        assert_eq!(
            codes,
            ["secret_missing", "secret_missing", "embed_not_routed"]
        );
        assert!(findings[0].message.contains("andromeda keys add openai"));
        assert_eq!(routes.route(ModelPurpose::Embed).unwrap().tier, Tier::None);
        assert_eq!(routes.route(ModelPurpose::Other).unwrap().tier, Tier::None);
    }

    /// A preset compiles as before, with a warning that it cannot be used.
    #[test]
    fn a_preset_in_a_route_is_a_warning() {
        let (_, findings) = compile(
            "[routes]\nchat = { provider = \"anthropic\", model = \"claude-a\" }\n\
             other = { provider = \"openrouter\", model = \"openai/gpt-5@preset/x\" }\n",
        )
        .unwrap();
        let preset: Vec<_> = findings
            .iter()
            .filter(|f| f.code == "preset_refused")
            .collect();
        assert_eq!(preset.len(), 1, "{findings:?}");
        assert!(preset[0].message.contains("openai/gpt-5@preset/x"));
    }

    /// Review of #106: `inherited` is false for a route written in the file.
    #[test]
    fn written_routes_are_not_marked_inherited() {
        let (routes, _) = compile(
            "[routes]\nchat = { provider = \"anthropic\", model = \"claude-a\" }\n\
             plan = { provider = \"anthropic\", model = \"claude-a\" }\n\
             summarize = { provider = \"anthropic\", model = \"claude-a\" }\n",
        )
        .unwrap();
        let inherited: Vec<_> = routes
            .routes
            .iter()
            .map(|r| (r.purpose, r.inherited))
            .collect();
        assert_eq!(
            inherited,
            [
                (ModelPurpose::Chat, false),
                (ModelPurpose::Plan, false),
                (ModelPurpose::Execute, true),
                (ModelPurpose::Triage, true),
                (ModelPurpose::Summarize, false),
            ]
        );
        let message = error(
            "[routes]\nchat = { provider = \"anthropic\", model = \"claude-a\" }\n\
             summarize = { provider = \"anthropic\", model = \"claude-b\" }\n",
        );
        assert!(message.contains("must equal routes.chat"), "{message}");
    }

    /// Review of #106: a fallback alone would leave LISA on its own default model.
    #[test]
    fn a_fallback_needs_a_chat_route() {
        let message =
            error("[fallback]\nstrong = [{ provider = \"openrouter\", model = \"v/m\" }]\n");
        assert!(message.contains("routes.chat"), "{message}");
    }

    #[test]
    fn allow_patterns_outside_the_provider_whitelist_are_flagged() {
        let (_, findings) = compile(
            "[routes]\nchat = { provider = \"anthropic\", model = \"claude-a\" }\n\
             [[allow]]\nprovider = \"anthropic\"\nmodels = [\"gpt-*\", \"claude-x-*\", \"c*\"]\n",
        )
        .unwrap();
        let ineffective: Vec<_> = findings
            .iter()
            .filter(|finding| finding.code == "allow_ineffective")
            .map(|finding| finding.message.as_str())
            .collect();
        assert_eq!(ineffective.len(), 1, "{findings:?}");
        assert!(ineffective[0].contains("gpt-*"));
    }
}
