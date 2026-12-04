//! The provider registry: `providers/builtin.toml` (Ring 0) merged with the
//! generation's `models/providers.toml` (Ring 1) (T05 §4.4).
//!
//! Compilation is a pure function of the two texts, so T08 can validate a
//! proposed change without a running gateway. Every rule below is a compile
//! error, reported with the file, the provider and the field.

use std::collections::{BTreeMap, BTreeSet};

use andromeda_core::{ProviderId, SecretName};
use serde::{Deserialize, Serialize};

use super::addr::{LOCAL_CONTROL_PORTS, is_local_allowed, is_public_unicast};
use super::family::Family;
use super::pricing::{Pricing, RawPrice, RawPricing};
use super::url::{BaseUrl, Host, Scheme};
use super::{Layer, ModelsError};

/// Current `schema` of both provider files.
pub const PROVIDERS_SCHEMA: u32 = 1;

/// Provider ids that only the built-in layer may define, each bound to the
/// family of the same name.
const NATIVE: [(&str, Family); 3] = [
    ("anthropic", Family::Anthropic),
    ("openai", Family::Openai),
    ("gemini", Family::Gemini),
];

/// Request headers an `auth` or `extra_headers` entry may never set.
const FORBIDDEN_HEADERS: [&str; 7] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "cookie",
    "te",
    "upgrade",
];

/// Headers that carry credentials or are set by the gateway itself; an
/// `extra_headers` entry may not set them either (T05 §4.6.5).
const RESERVED_EXTRA_HEADERS: [&str; 13] = [
    "authorization",
    "x-api-key",
    "x-goog-api-key",
    "accept-encoding",
    "forwarded",
    "via",
    "expect",
    "set-cookie",
    // Decide which organization or project is billed; stripped from inbound
    // requests (T05 §4.6.5), so a Ring 1 change must not re-add them.
    "openai-organization",
    "openai-project",
    // Could turn an allowed POST into a method the route whitelist forbids.
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkClass {
    /// `https` only; addresses must be public unicast.
    #[default]
    Public,
    /// `http` allowed; addresses must be loopback, RFC 1918 or ULA.
    Local,
}

/// Where a compiled provider came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSource {
    Builtin,
    Overlay,
}

/// How the probe endpoint checks a provider (T05 §4.11.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProbeSpec {
    /// `GET` the model list with the real key; costs nothing. A struct
    /// variant so that unknown fields are rejected (00 §8).
    Models {},
    /// A `max_tokens = 1` request to `model`; costs a little.
    Chat { model: String },
}

/// `auth.value` split around its single `{secret}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthTemplate {
    pub header: String,
    pub prefix: String,
    pub suffix: String,
}

/// A model whitelist entry: exact, or a prefix ending in `*`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ModelPattern(String);

impl ModelPattern {
    /// # Errors
    /// Returns why `text` is not a valid entry.
    pub fn parse(text: &str) -> Result<Self, String> {
        let body = text.strip_suffix('*').unwrap_or(text);
        if text.is_empty() || text.len() > 128 {
            return Err("must be 1-128 characters".into());
        }
        if !body.bytes().all(model_name_byte) {
            return Err(format!(
                "{text:?} may contain only letters, digits and . _ - : / @ +, and * only at the end"
            ));
        }
        Ok(Self(text.to_owned()))
    }

    #[must_use]
    pub fn matches(&self, model: &str) -> bool {
        match self.0.strip_suffix('*') {
            Some(prefix) => model.starts_with(prefix),
            None => model == self.0,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn model_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"._-:/@+".contains(&byte)
}

/// Whether `model` is a valid concrete model name (no wildcard).
pub(crate) fn valid_model_name(model: &str) -> bool {
    !model.is_empty() && model.len() <= 128 && model.bytes().all(model_name_byte)
}

/// Default models a built-in provider suggests for the first-run wizard.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Suggested {
    pub strong: Option<String>,
    pub small: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderLimits {
    pub max_concurrency: u32,
    /// `None` uses `[gateway] total_timeout_seconds`.
    pub total_timeout_seconds: Option<u64>,
}

/// One compiled provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    pub id: ProviderId,
    pub display_name: String,
    pub family: Family,
    pub base_url: BaseUrl,
    pub network: NetworkClass,
    pub secret: Option<SecretName>,
    pub auth: Option<AuthTemplate>,
    pub models: Vec<ModelPattern>,
    /// `None`: the family's whole whitelist.
    pub paths: Option<BTreeSet<&'static str>>,
    pub extra_headers: BTreeMap<String, String>,
    pub require_stream_usage: bool,
    pub enabled: bool,
    pub probe: ProbeSpec,
    pub limits: ProviderLimits,
    pub suggested: Suggested,
    pub source: ProviderSource,
    /// Fields of a built-in provider that the overlay changed.
    pub overridden: Vec<&'static str>,
}

impl Provider {
    /// The gateway path prefix, derived from the id (T05 §4.6.1).
    #[must_use]
    pub fn gateway_path(&self) -> String {
        if NATIVE.iter().any(|(id, _)| *id == self.id.as_str()) {
            format!("/{}", self.id)
        } else {
            format!("/compat/{}", self.id)
        }
    }

    /// Whether the provider's own whitelist admits `model`.
    #[must_use]
    pub fn allows_model(&self, model: &str) -> bool {
        self.models.iter().any(|pattern| pattern.matches(model))
    }

    /// Whether the route (from [`Family::routes`]) is reachable.
    #[must_use]
    pub fn allows_route(&self, route: &str) -> bool {
        self.family.routes().contains(&route)
            && self
                .paths
                .as_ref()
                .is_none_or(|paths| paths.contains(route))
    }
}

/// The merged registry and price table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledProviders {
    providers: BTreeMap<ProviderId, Provider>,
    pricing: Pricing,
}

impl CompiledProviders {
    #[must_use]
    pub fn get(&self, id: &ProviderId) -> Option<&Provider> {
        self.providers.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Provider> {
        self.providers.values()
    }

    #[must_use]
    pub fn pricing(&self) -> &Pricing {
        &self.pricing
    }

    /// Upstream origins (`scheme://host[:port]`) of the enabled providers,
    /// for T08's new-egress check (V9). The scheme is included so that a
    /// switch from https to http shows up as a difference.
    #[must_use]
    pub fn upstream_hosts(&self) -> BTreeSet<String> {
        self.iter()
            .filter(|provider| provider.enabled)
            .map(|provider| provider.base_url.origin())
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvidersFile {
    schema: u32,
    #[serde(default)]
    provider: Vec<RawProvider>,
    pricing: Option<RawPricing>,
    #[serde(default)]
    price: Vec<RawPrice>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuth {
    header: String,
    value: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    max_concurrency: Option<u32>,
    total_timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSuggested {
    #[serde(default)]
    strong: String,
    #[serde(default)]
    small: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProvider {
    id: ProviderId,
    display_name: Option<String>,
    family: Option<Family>,
    base_url: Option<String>,
    network: Option<NetworkClass>,
    secret: Option<SecretName>,
    auth: Option<RawAuth>,
    models: Option<Vec<String>>,
    paths: Option<Vec<String>>,
    extra_headers: Option<BTreeMap<String, String>>,
    require_stream_usage: Option<bool>,
    enabled: Option<bool>,
    probe: Option<ProbeSpec>,
    limits: Option<RawLimits>,
    suggested: Option<RawSuggested>,
}

impl RawProvider {
    /// Applies an overlay entry to a built-in one. Only the fields T05 §4.4.1
    /// lists may change.
    fn merge(&mut self, overlay: Self) -> Result<Vec<&'static str>, (&'static str, String)> {
        let forbidden = [
            ("family", overlay.family.is_some()),
            ("network", overlay.network.is_some()),
            ("auth", overlay.auth.is_some()),
            ("paths", overlay.paths.is_some()),
            ("suggested", overlay.suggested.is_some()),
        ];
        if let Some((field, _)) = forbidden.iter().find(|(_, set)| *set) {
            return Err((
                field,
                "cannot be changed for a built-in provider; only display_name, base_url, \
                 secret, models, enabled, extra_headers, limits, probe and \
                 require_stream_usage can"
                    .into(),
            ));
        }
        let mut changed = Vec::new();
        macro_rules! take {
            ($($field:ident),+) => {$(
                if overlay.$field.is_some() {
                    self.$field = overlay.$field;
                    changed.push(stringify!($field));
                }
            )+};
        }
        take!(
            display_name,
            base_url,
            secret,
            models,
            enabled,
            extra_headers,
            limits,
            probe,
            require_stream_usage
        );
        Ok(changed)
    }
}

fn parse_file(text: &str, layer: Layer) -> Result<ProvidersFile, ModelsError> {
    let file: ProvidersFile =
        toml::from_str(text).map_err(|error| ModelsError::new(layer, "", error.message()))?;
    if file.schema != PROVIDERS_SCHEMA {
        return Err(ModelsError::new(
            layer,
            "schema",
            format!(
                "unsupported schema {}; expected {PROVIDERS_SCHEMA}",
                file.schema
            ),
        ));
    }
    let mut seen = BTreeSet::new();
    for provider in &file.provider {
        if !seen.insert(provider.id.clone()) {
            return Err(ModelsError::provider(
                layer,
                &provider.id,
                "id",
                "is defined twice in this file",
            ));
        }
    }
    Ok(file)
}

/// Merges and compiles the built-in registry and an optional overlay.
///
/// # Errors
/// Returns the first [`ModelsError`]: a syntax or schema error, a duplicate
/// id, an overlay that changes a protected field of a built-in provider or
/// defines a native id, a missing required field, or an invalid value.
pub fn compile_providers(
    builtin: &str,
    overlay: Option<&str>,
) -> Result<CompiledProviders, ModelsError> {
    let builtin_file = parse_file(builtin, Layer::Builtin)?;
    if builtin_file.pricing.is_some() || !builtin_file.price.is_empty() {
        return Err(ModelsError::new(
            Layer::Builtin,
            "pricing",
            "prices belong in the generation's models/providers.toml",
        ));
    }
    let overlay_file = overlay
        .map(|text| parse_file(text, Layer::Overlay))
        .transpose()?;
    let (mut overlay_providers, raw_pricing, raw_prices) = match overlay_file {
        Some(file) => (
            file.provider
                .into_iter()
                .map(|provider| (provider.id.clone(), provider))
                .collect::<BTreeMap<_, _>>(),
            file.pricing,
            file.price,
        ),
        None => (BTreeMap::new(), None, Vec::new()),
    };

    let mut providers = BTreeMap::new();
    for mut raw in builtin_file.provider {
        let id = raw.id.clone();
        let overridden = match overlay_providers.remove(&id) {
            Some(overlay) => raw.merge(overlay).map_err(|(field, message)| {
                ModelsError::provider(Layer::Overlay, &id, field, message)
            })?,
            None => Vec::new(),
        };
        let layer = if overridden.is_empty() {
            Layer::Builtin
        } else {
            Layer::Overlay
        };
        let mut provider = compile_one(raw, layer, ProviderSource::Builtin)?;
        provider.overridden = overridden;
        providers.insert(id, provider);
    }
    for (id, raw) in overlay_providers {
        if NATIVE.iter().any(|(native, _)| *native == id.as_str()) {
            return Err(ModelsError::provider(
                Layer::Overlay,
                &id,
                "id",
                "is reserved for the built-in registry",
            ));
        }
        if raw.suggested.is_some() {
            return Err(ModelsError::provider(
                Layer::Overlay,
                &id,
                "suggested",
                "only the built-in registry suggests models",
            ));
        }
        if raw.family.is_some_and(|family| family != Family::Openai) {
            return Err(ModelsError::provider(
                Layer::Overlay,
                &id,
                "family",
                "an added provider must use the openai family; LISA's fallback channel only speaks the OpenAI protocol",
            ));
        }
        providers.insert(
            id,
            compile_one(raw, Layer::Overlay, ProviderSource::Overlay)?,
        );
    }
    for provider in providers.values() {
        if let Some((_, family)) = NATIVE
            .iter()
            .find(|(native, _)| *native == provider.id.as_str())
            && provider.family != *family
        {
            return Err(ModelsError::provider(
                Layer::Builtin,
                &provider.id,
                "family",
                format!("must be {}", family.as_str()),
            ));
        }
    }
    let pricing = Pricing::compile(raw_pricing, raw_prices, &providers)?;
    Ok(CompiledProviders { providers, pricing })
}

#[allow(clippy::too_many_lines)] // One rule per field, in table order (T05 §4.4.2).
fn compile_one(
    raw: RawProvider,
    layer: Layer,
    source: ProviderSource,
) -> Result<Provider, ModelsError> {
    let id = raw.id.clone();
    let error = |field: &str, message: String| ModelsError::provider(layer, &id, field, message);

    let display_name = raw.display_name.unwrap_or_else(|| id.to_string());
    if display_name.chars().count() > 64 || display_name.chars().any(char::is_control) {
        return Err(error(
            "display_name",
            "must be at most 64 characters without control characters".into(),
        ));
    }
    let family = raw
        .family
        .ok_or_else(|| error("family", "is required".into()))?;
    let base_url_text = raw
        .base_url
        .ok_or_else(|| error("base_url", "is required".into()))?;
    let base_url = BaseUrl::parse(&base_url_text)
        .map_err(|message| error("base_url", format!("{base_url_text:?}: {message}")))?;
    let network = raw.network.unwrap_or_default();
    match network {
        NetworkClass::Public => {
            if base_url.scheme != Scheme::Https {
                return Err(error("base_url", "a public provider must use https".into()));
            }
            match &base_url.host {
                Host::Ip(ip) if !is_public_unicast(*ip) => {
                    return Err(error(
                        "base_url",
                        format!(
                            "{ip} is not a public unicast address; a public provider cannot point at \
                             loopback, private, link-local or metadata addresses"
                        ),
                    ));
                }
                Host::Name(name) if name == "localhost" || name.ends_with(".localhost") => {
                    return Err(error(
                        "base_url",
                        "a public provider cannot point at localhost; use network = \"local\""
                            .into(),
                    ));
                }
                _ => {}
            }
        }
        NetworkClass::Local => {
            if let Host::Ip(ip) = &base_url.host
                && !is_local_allowed(*ip)
            {
                return Err(error(
                    "base_url",
                    format!(
                        "{ip} is not a loopback, RFC 1918 or ULA address (cloud metadata \
                         addresses are refused)"
                    ),
                ));
            }
            if LOCAL_CONTROL_PORTS.contains(&base_url.port) {
                return Err(error(
                    "base_url",
                    format!(
                        "port {} belongs to a local control surface (LISA Web, the gateway, \
                         the v0.1 listener or RFB)",
                        base_url.port
                    ),
                ));
            }
        }
    }

    let secret = raw.secret;
    if network == NetworkClass::Public && secret.is_none() {
        return Err(error("secret", "is required for a public provider".into()));
    }
    // A key must not cross the network in clear text: a local provider
    // that is given a key and is not on the loopback interface needs https.
    if network == NetworkClass::Local
        && secret.is_some()
        && base_url.scheme == Scheme::Http
        && !matches!(&base_url.host, Host::Ip(ip) if ip.to_canonical().is_loopback())
    {
        return Err(error(
            "base_url",
            "a local provider that uses a key must use https unless it is on 127.0.0.1 or [::1]"
                .into(),
        ));
    }
    let auth = match (&secret, raw.auth) {
        (Some(_), Some(auth)) => {
            Some(compile_auth(&auth).map_err(|message| error("auth", message))?)
        }
        (Some(_), None) => return Err(error("auth", "is required when secret is set".into())),
        (None, Some(_)) => {
            return Err(error(
                "auth",
                "has nothing to inject without a secret".into(),
            ));
        }
        (None, None) => None,
    };

    let models = raw
        .models
        .unwrap_or_else(|| vec!["*".to_owned()])
        .iter()
        .map(|text| ModelPattern::parse(text))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|message| error("models", message))?;
    if models.is_empty() {
        return Err(error(
            "models",
            "must not be empty; set enabled = false to switch a provider off".into(),
        ));
    }

    let paths = raw
        .paths
        .map(|paths| {
            paths
                .iter()
                .map(|path| {
                    family
                        .routes()
                        .iter()
                        .copied()
                        .find(|route| route == path)
                        .ok_or_else(|| {
                            error(
                                "paths",
                                format!(
                                    "{path:?} is not a {} route; allowed: {:?}",
                                    family.as_str(),
                                    family.routes()
                                ),
                            )
                        })
                })
                .collect::<Result<BTreeSet<_>, _>>()
        })
        .transpose()?;

    let extra_headers = raw.extra_headers.unwrap_or_default();
    for (name, value) in &extra_headers {
        check_header_name(name).map_err(|message| error("extra_headers", message))?;
        if RESERVED_EXTRA_HEADERS.contains(&name.as_str())
            || name.starts_with("x-andromeda-")
            || name.starts_with("x-forwarded-")
            || auth.as_ref().is_some_and(|auth| &auth.header == name)
        {
            return Err(error(
                "extra_headers",
                format!("{name:?} carries credentials or is set by the gateway"),
            ));
        }
        if !value.bytes().all(header_value_byte) {
            return Err(error(
                "extra_headers",
                format!("the value of {name:?} must be printable ASCII"),
            ));
        }
    }

    if raw.require_stream_usage.is_some() && family != Family::Openai {
        return Err(error(
            "require_stream_usage",
            "applies to the openai family only".into(),
        ));
    }
    let require_stream_usage = raw
        .require_stream_usage
        .unwrap_or(family == Family::Openai && network == NetworkClass::Public);

    let probe = raw.probe.unwrap_or(ProbeSpec::Models {});
    if let ProbeSpec::Chat { model } = &probe
        && (!valid_model_name(model) || !models.iter().any(|pattern| pattern.matches(model)))
    {
        return Err(error(
            "probe",
            format!("model {model:?} is not a model this provider allows"),
        ));
    }

    let limits = raw.limits.unwrap_or(RawLimits {
        max_concurrency: None,
        total_timeout_seconds: None,
    });
    let limits = ProviderLimits {
        max_concurrency: limits.max_concurrency.unwrap_or(8),
        total_timeout_seconds: limits.total_timeout_seconds,
    };
    if limits.max_concurrency == 0 || limits.total_timeout_seconds == Some(0) {
        return Err(error("limits", "values must be at least 1".into()));
    }

    let suggested = raw
        .suggested
        .map_or_else(Suggested::default, |raw| Suggested {
            strong: Some(raw.strong).filter(|text| !text.is_empty()),
            small: Some(raw.small).filter(|text| !text.is_empty()),
        });
    for model in suggested.strong.iter().chain(suggested.small.iter()) {
        if !valid_model_name(model) {
            return Err(error("suggested", format!("{model:?} is not a model name")));
        }
    }

    Ok(Provider {
        display_name,
        family,
        base_url,
        network,
        secret,
        auth,
        models,
        paths,
        extra_headers,
        require_stream_usage,
        enabled: raw.enabled.unwrap_or(true),
        probe,
        limits,
        suggested,
        source,
        overridden: Vec::new(),
        id,
    })
}

fn compile_auth(raw: &RawAuth) -> Result<AuthTemplate, String> {
    check_header_name(&raw.header)?;
    let mut parts = raw.value.split("{secret}");
    let (Some(prefix), Some(suffix), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("value must contain {secret} exactly once".into());
    };
    if !raw.value.bytes().all(header_value_byte) {
        return Err("value must be printable ASCII".into());
    }
    Ok(AuthTemplate {
        header: raw.header.clone(),
        prefix: prefix.to_owned(),
        suffix: suffix.to_owned(),
    })
}

fn check_header_name(name: &str) -> Result<(), String> {
    let bytes = name.as_bytes();
    let shaped = matches!(bytes.first(), Some(b'a'..=b'z'))
        && bytes.len() <= 64
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-');
    if !shaped {
        return Err(format!(
            "header {name:?} must match ^[a-z][a-z0-9-]{{0,63}}$"
        ));
    }
    if FORBIDDEN_HEADERS.contains(&name) || name.starts_with("proxy-") {
        return Err(format!("header {name:?} cannot be set by a provider"));
    }
    Ok(())
}

fn header_value_byte(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::BUILTIN_PROVIDERS;

    fn id(text: &str) -> ProviderId {
        ProviderId::new(text).unwrap()
    }

    fn builtin() -> CompiledProviders {
        compile_providers(BUILTIN_PROVIDERS, None).expect("shipped builtin compiles")
    }

    fn with_overlay(overlay: &str) -> Result<CompiledProviders, ModelsError> {
        compile_providers(BUILTIN_PROVIDERS, Some(&format!("schema = 1\n{overlay}")))
    }

    fn overlay_error(overlay: &str) -> String {
        with_overlay(overlay).unwrap_err().to_string()
    }

    #[test]
    fn the_shipped_builtin_registry_compiles_as_documented() {
        let registry = builtin();
        let ids: Vec<_> = registry.iter().map(|p| p.id.to_string()).collect();
        assert_eq!(
            ids,
            [
                "anthropic",
                "deepseek",
                "gemini",
                "local",
                "moonshot",
                "openai",
                "openrouter",
                "xai"
            ]
        );
        let anthropic = registry.get(&id("anthropic")).unwrap();
        assert_eq!(anthropic.family, Family::Anthropic);
        assert_eq!(anthropic.base_url.to_string(), "https://api.anthropic.com");
        assert_eq!(anthropic.gateway_path(), "/anthropic");
        assert_eq!(
            anthropic.auth,
            Some(AuthTemplate {
                header: "x-api-key".into(),
                prefix: String::new(),
                suffix: String::new()
            })
        );
        assert!(anthropic.allows_model("claude-sonnet-4-6"));
        assert!(!anthropic.allows_model("gpt-5"));
        assert_eq!(anthropic.suggested, Suggested::default());
        assert!(!anthropic.require_stream_usage, "openai family only");

        let openai = registry.get(&id("openai")).unwrap();
        assert!(openai.require_stream_usage);
        assert_eq!(openai.auth.as_ref().unwrap().prefix, "Bearer ");
        assert!(openai.allows_model("anything"), "models defaults to *");

        let xai = registry.get(&id("xai")).unwrap();
        assert_eq!(xai.gateway_path(), "/compat/xai");
        assert_eq!(xai.secret, Some(SecretName::new("xai_api_key").unwrap()));

        let local = registry.get(&id("local")).unwrap();
        assert!(!local.enabled);
        assert_eq!(local.network, NetworkClass::Local);
        assert!(!local.require_stream_usage);
        assert_eq!(local.secret, None);
        assert_eq!(local.auth, None);

        assert!(registry.iter().all(|p| p.source == ProviderSource::Builtin));
        assert!(!registry.pricing().enabled);
    }

    #[test]
    fn upstream_hosts_lists_enabled_providers_only() {
        let hosts = builtin().upstream_hosts();
        assert!(hosts.contains("https://api.anthropic.com"));
        assert!(hosts.contains("https://openrouter.ai"));
        assert!(
            !hosts.contains("http://127.0.0.1:11434"),
            "local is disabled"
        );
        let enabled = with_overlay("[[provider]]\nid = \"local\"\nenabled = true\n").unwrap();
        assert!(enabled.upstream_hosts().contains("http://127.0.0.1:11434"));
    }

    #[test]
    fn an_overlay_may_change_only_the_documented_fields() {
        let registry = with_overlay(
            "[[provider]]\nid = \"openrouter\"\ndisplay_name = \"OR\"\nmodels = [\"anthropic/*\"]\n\
             enabled = false\nlimits = { max_concurrency = 2 }\n",
        )
        .unwrap();
        let openrouter = registry.get(&id("openrouter")).unwrap();
        assert_eq!(openrouter.display_name, "OR");
        assert!(!openrouter.enabled);
        assert_eq!(openrouter.limits.max_concurrency, 2);
        assert_eq!(openrouter.source, ProviderSource::Builtin);
        assert_eq!(
            openrouter.overridden,
            ["display_name", "models", "enabled", "limits"]
        );
        for field in [
            "family = \"anthropic\"",
            "network = \"local\"",
            "auth = { header = \"x-api-key\", value = \"{secret}\" }",
            "paths = [\"POST /chat/completions\"]",
            "suggested = { strong = \"x\" }",
        ] {
            let message = overlay_error(&format!("[[provider]]\nid = \"openai\"\n{field}\n"));
            let name = field.split(' ').next().unwrap();
            assert!(
                message.contains(&format!("field {name}")) && message.contains("cannot be changed"),
                "{message}"
            );
        }
    }

    #[test]
    fn added_providers_must_be_complete_openai_compatible_and_not_native() {
        let registry = with_overlay(
            "[[provider]]\nid = \"acme\"\nfamily = \"openai\"\nbase_url = \"https://llm.acme.example/v1\"\n\
             secret = \"acme_api_key\"\nauth = { header = \"authorization\", value = \"Bearer {secret}\" }\n",
        )
        .unwrap();
        let acme = registry.get(&id("acme")).unwrap();
        assert_eq!(acme.source, ProviderSource::Overlay);
        assert_eq!(acme.gateway_path(), "/compat/acme");
        assert!(acme.require_stream_usage);
        assert!(
            registry
                .upstream_hosts()
                .contains("https://llm.acme.example")
        );

        assert!(overlay_error(
            "[[provider]]\nid = \"acme\"\nfamily = \"anthropic\"\nbase_url = \"https://a.example\"\nsecret = \"k\"\nauth = { header = \"x-api-key\", value = \"{secret}\" }\n"
        )
        .contains("openai family"));
        assert!(
            overlay_error("[[provider]]\nid = \"acme\"\nfamily = \"openai\"\n")
                .contains("base_url")
        );
        assert!(overlay_error(
            "[[provider]]\nid = \"acme\"\nfamily = \"openai\"\nbase_url = \"https://a.example\"\n"
        )
        .contains("field secret"));
        assert!(overlay_error(
            "[[provider]]\nid = \"acme\"\nfamily = \"openai\"\nbase_url = \"https://a.example\"\nsecret = \"k\"\n"
        )
        .contains("field auth"));
        assert!(
            overlay_error("[[provider]]\nid = \"acme\"\nsuggested = { strong = \"m\" }\n")
                .contains("suggested")
        );
    }

    #[test]
    fn native_ids_cannot_be_created_by_the_overlay() {
        let builtin_without_gemini =
            BUILTIN_PROVIDERS.replace("id = \"gemini\"", "id = \"gemini-old\"");
        let error = compile_providers(
            &builtin_without_gemini,
            Some("schema = 1\n[[provider]]\nid = \"gemini\"\nfamily = \"openai\"\nbase_url = \"https://g.example\"\nsecret = \"g\"\nauth = { header = \"x-goog-api-key\", value = \"{secret}\" }\n"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("reserved"), "{error}");
    }

    /// T05 §6 对抗: `base_url` pointing at cloud metadata is a compile error.
    #[test]
    fn public_providers_cannot_point_at_internal_addresses() {
        for url in [
            "https://169.254.169.254/latest",
            "https://127.0.0.1/v1",
            "https://10.0.0.8/v1",
            "https://[::1]/v1",
            "https://[::ffff:169.254.169.254]/v1",
            "https://localhost/v1",
            "https://api.localhost/v1",
        ] {
            let message = overlay_error(&format!(
                "[[provider]]\nid = \"openrouter\"\nbase_url = \"{url}\"\n"
            ));
            assert!(message.contains("field base_url"), "{url}: {message}");
        }
        assert!(
            overlay_error(
                "[[provider]]\nid = \"openrouter\"\nbase_url = \"http://openrouter.ai/api/v1\"\n"
            )
            .contains("https")
        );
    }

    #[test]
    fn local_providers_cannot_point_at_metadata_or_control_surfaces() {
        for url in [
            "http://169.254.169.254/v1",
            "http://[fd00:ec2::254]/v1",
            "http://8.8.8.8/v1",
            "http://127.0.0.1:7780/v1",
            "http://127.0.0.1:5757/v1",
            "http://127.0.0.1:7777/v1",
            "http://127.0.0.1:5900/v1",
        ] {
            let message = overlay_error(&format!(
                "[[provider]]\nid = \"local\"\nbase_url = \"{url}\"\nenabled = true\n"
            ));
            assert!(message.contains("field base_url"), "{url}: {message}");
        }
        with_overlay("[[provider]]\nid = \"local\"\nbase_url = \"http://192.168.1.20:8000/v1\"\nenabled = true\n")
            .expect("private network is fine for local");
    }

    #[test]
    fn auth_templates_and_headers_are_validated() {
        let base = "[[provider]]\nid = \"acme\"\nfamily = \"openai\"\nbase_url = \"https://a.example/v1\"\nsecret = \"acme_api_key\"\n";
        for (auth, needle) in [
            (
                "auth = { header = \"authorization\", value = \"Bearer\" }",
                "exactly once",
            ),
            (
                "auth = { header = \"authorization\", value = \"{secret}{secret}\" }",
                "exactly once",
            ),
            (
                "auth = { header = \"Authorization\", value = \"{secret}\" }",
                "must match",
            ),
            (
                "auth = { header = \"host\", value = \"{secret}\" }",
                "cannot be set",
            ),
            (
                "auth = { header = \"proxy-authorization\", value = \"{secret}\" }",
                "cannot be set",
            ),
            (
                "auth = { header = \"cookie\", value = \"s={secret}\" }",
                "cannot be set",
            ),
            (
                "auth = { header = \"authorization\", value = \"Bearer {secret}\\r\\nX: 1\" }",
                "printable",
            ),
        ] {
            let message = overlay_error(&format!("{base}{auth}\n"));
            assert!(message.contains(needle), "{auth}: {message}");
        }
        let auth = "auth = { header = \"authorization\", value = \"Bearer {secret}\" }\n";
        for (extra, ok) in [
            (
                "extra_headers = { \"http-referer\" = \"https://andromeda.local\" }",
                true,
            ),
            ("extra_headers = { \"x-title\" = \"Andromeda\" }", true),
            (
                "extra_headers = { \"authorization\" = \"Bearer x\" }",
                false,
            ),
            ("extra_headers = { \"x-api-key\" = \"x\" }", false),
            ("extra_headers = { \"x-andromeda-session\" = \"x\" }", false),
            (
                "extra_headers = { \"x-forwarded-for\" = \"1.2.3.4\" }",
                false,
            ),
            ("extra_headers = { \"x-title\" = \"line\\nbreak\" }", false),
            (
                "extra_headers = { \"openai-organization\" = \"org-x\" }",
                false,
            ),
            ("extra_headers = { \"openai-project\" = \"proj-x\" }", false),
            (
                "extra_headers = { \"x-http-method-override\" = \"DELETE\" }",
                false,
            ),
            ("extra_headers = { \"x-http-method\" = \"DELETE\" }", false),
            (
                "extra_headers = { \"x-method-override\" = \"DELETE\" }",
                false,
            ),
        ] {
            let result = with_overlay(&format!("{base}{auth}{extra}\n"));
            assert_eq!(result.is_ok(), ok, "{extra}: {result:?}");
        }
    }

    #[test]
    fn paths_models_probe_and_limits_are_validated() {
        let registry = with_overlay(
            "[[provider]]\nid = \"acme\"\nfamily = \"openai\"\nbase_url = \"https://a.example/v1\"\nsecret = \"k\"\n\
             auth = { header = \"authorization\", value = \"Bearer {secret}\" }\npaths = [\"POST /chat/completions\"]\n\
             models = [\"acme/*\", \"exact-model:free\"]\nprobe = { kind = \"chat\", model = \"exact-model:free\" }\n",
        )
        .unwrap();
        let acme = registry.get(&id("acme")).unwrap();
        assert!(acme.allows_route("POST /chat/completions"));
        assert!(!acme.allows_route("GET /models"), "narrowed");
        assert!(!acme.allows_route("POST /files"));
        assert!(acme.allows_model("acme/large"));
        assert!(acme.allows_model("exact-model:free"));
        assert!(!acme.allows_model("exact-model"));

        let base = "[[provider]]\nid = \"acme\"\nfamily = \"openai\"\nbase_url = \"https://a.example/v1\"\nsecret = \"k\"\nauth = { header = \"authorization\", value = \"Bearer {secret}\" }\n";
        for (line, field) in [
            ("paths = [\"POST /files\"]", "paths"),
            ("paths = [\"POST /v1/messages\"]", "paths"),
            ("models = []", "models"),
            ("models = [\"a*b\"]", "models"),
            ("models = [\"bad model\"]", "models"),
            ("probe = { kind = \"chat\", model = \"other\" }", "probe"),
            ("probe = { kind = \"chat\", model = \"acme/*\" }", "probe"),
            ("limits = { max_concurrency = 0 }", "limits"),
            ("limits = { total_timeout_seconds = 0 }", "limits"),
            ("display_name = \"bad\\u0007name\"", "display_name"),
        ] {
            let mut text = format!("{base}{line}\n");
            if field == "probe" {
                text = text.replace("probe", "models = [\"acme/*\"]\nprobe");
            }
            let message = overlay_error(&text);
            assert!(
                message.contains(&format!("field {field}")),
                "{line}: {message}"
            );
        }
        let message =
            overlay_error("[[provider]]\nid = \"anthropic\"\nrequire_stream_usage = false\n");
        assert!(message.contains("openai family only"), "{message}");
    }

    #[test]
    fn file_level_errors_name_the_layer() {
        assert!(
            compile_providers("schema = 2\n", None)
                .unwrap_err()
                .to_string()
                .contains("schema")
        );
        let error =
            compile_providers(BUILTIN_PROVIDERS, Some("schema = 1\nunknown = 1\n")).unwrap_err();
        assert!(
            error.to_string().starts_with("models/providers.toml"),
            "{error}"
        );
        let error = compile_providers(
            BUILTIN_PROVIDERS,
            Some("schema = 1\n[[provider]]\nid = \"xai\"\n[[provider]]\nid = \"xai\"\n"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("defined twice"), "{error}");
        let error = compile_providers(
            &format!("{BUILTIN_PROVIDERS}\n[pricing]\nenabled = true\n"),
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("prices belong"), "{error}");
        let swapped = BUILTIN_PROVIDERS.replacen("family = \"openai\"", "family = \"gemini\"", 1);
        let error = compile_providers(&swapped, None).unwrap_err();
        assert!(error.to_string().contains("must be openai"), "{error}");
    }

    /// Review of #105: a unit variant would accept `{ kind = "models", junk = 1 }`.
    #[test]
    fn probe_specs_reject_unknown_fields() {
        let message = overlay_error(
            "[[provider]]\nid = \"openai\"\nprobe = { kind = \"models\", junk = 1 }\n",
        );
        assert!(message.contains("junk"), "{message}");
        with_overlay("[[provider]]\nid = \"openai\"\nprobe = { kind = \"models\" }\n")
            .expect("plain models probe");
    }

    #[test]
    fn a_keyed_local_provider_off_loopback_needs_https() {
        let base = "[[provider]]\nid = \"lan\"\nfamily = \"openai\"\nnetwork = \"local\"\nsecret = \"lan_api_key\"\nauth = { header = \"authorization\", value = \"Bearer {secret}\" }\n";
        let message = overlay_error(&format!(
            "{base}base_url = \"http://192.168.1.20:8000/v1\"\n"
        ));
        assert!(message.contains("must use https"), "{message}");
        with_overlay(&format!(
            "{base}base_url = \"https://192.168.1.20:8000/v1\"\n"
        ))
        .expect("https on a LAN");
        with_overlay(&format!("{base}base_url = \"http://127.0.0.1:8000/v1\"\n"))
            .expect("loopback may stay http");
    }
}
