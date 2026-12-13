//! The model-related environment of the LISA process (T05 §4.5.4).
//!
//! T11 applies this exactly: every variable in `set`, and none of `unset`.
//! The gateway token appears as [`EnvValue::GatewayToken`] and is substituted
//! only by [`LisaModelEnv::resolve`], so the environment can be built, diffed
//! and digested without a token in hand. The digest covers everything except
//! the token, so rotating a token or replacing a key never changes it, and a
//! changed digest is exactly "LISA must restart to see the new routes".

use std::collections::BTreeMap;
use std::fmt;

use andromeda_core::encoding::{canonical_json, hex};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::CompiledModels;
use crate::config::GatewayDeploy;

/// Variables that must never be present in LISA's environment.
///
/// - `ANTHROPIC_AUTH_TOKEN` would win over `ANTHROPIC_API_KEY`;
/// - `GOOGLE_API_KEY`, `TAKO_KEY`, Gemini enterprise switches and the managed
///   session would route around the gateway;
/// - the proxy variables would send the token through a proxy;
/// - the preset `*_API_KEY`s make LISA send the key to hard-coded public
///   endpoints, so they must never hold the token (T11 F16).
pub const ALWAYS_UNSET: [&str; 34] = [
    "ANTHROPIC_AUTH_TOKEN",
    "GOOGLE_API_KEY",
    "TAKO_KEY",
    "LISA_PROVIDER",
    "LISA_EMBED_MODEL",
    "OLLAMA_HOST",
    "LISA_MANAGED_SESSION",
    "LISA_MANAGED_BASE",
    "GOOGLE_GENAI_USE_ENTERPRISE",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "GOOGLE_GEMINI_BASE_URL",
    "GOOGLE_VERTEX_BASE_URL",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "DEEPSEEK_API_KEY",
    "MISTRAL_API_KEY",
    "PERPLEXITY_API_KEY",
    "XAI_API_KEY",
    "ARK_API_KEY",
    "DASHSCOPE_API_KEY",
    "MOONSHOT_API_KEY",
    "ZHIPU_API_KEY",
    "STEPFUN_API_KEY",
    "LINGYI_API_KEY",
    "BAICHUAN_API_KEY",
    "MINIMAX_API_KEY",
    "HUNYUAN_API_KEY",
    "LISA_MODEL",
    "LISA_MODEL_SMALL",
    "LISA_MODEL_FALLBACK",
];

/// The three model-name variables; they are in `unset` only when not set.
const MODEL_VARS: [&str; 3] = ["LISA_MODEL", "LISA_MODEL_SMALL", "LISA_MODEL_FALLBACK"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvValue {
    Text(String),
    /// Replaced by the gateway token in [`LisaModelEnv::resolve`].
    GatewayToken,
}

/// The model-related environment of one LISA process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LisaModelEnv {
    set: Vec<(&'static str, EnvValue)>,
    unset: Vec<&'static str>,
    digest: String,
}

impl LisaModelEnv {
    /// Builds the environment for `models` with the gateway of `deploy`.
    ///
    /// Takes the validated deployment rather than a bare address: the token
    /// travels in plain HTTP, so the base URLs must point at loopback, and
    /// [`GatewayDeploy`] cannot hold any other address.
    #[must_use]
    pub fn build(models: &CompiledModels, deploy: &GatewayDeploy) -> Self {
        let gateway = deploy.listen();
        let base = |path: &str| EnvValue::Text(format!("http://{gateway}{path}"));
        let mut set = vec![
            ("ANTHROPIC_BASE_URL", base("/anthropic")),
            ("ANTHROPIC_API_KEY", EnvValue::GatewayToken),
            ("OPENAI_BASE_URL", base("/openai")),
            ("OPENAI_API_KEY", EnvValue::GatewayToken),
            ("GEMINI_BASE_URL", base("/gemini")),
            ("GEMINI_API_KEY", EnvValue::GatewayToken),
            ("LISA_BASE_URL", base("/compat/_auto")),
            ("LISA_API_KEY", EnvValue::GatewayToken),
        ];
        let routes = models.routes();
        if let Some(strong) = routes.strong() {
            set.push(("LISA_MODEL", EnvValue::Text(strong.lisa_model.clone())));
            // Must be explicit: unset, LISA picks a small model of the same
            // family itself, which the whitelist would then reject.
            let small = routes.small().unwrap_or(strong);
            set.push(("LISA_MODEL_SMALL", EnvValue::Text(small.lisa_model.clone())));
        }
        if !routes.fallback.is_empty() {
            let chain: Vec<_> = routes
                .fallback
                .iter()
                .map(|target| target.lisa_model.as_str())
                .collect();
            set.push(("LISA_MODEL_FALLBACK", EnvValue::Text(chain.join(","))));
        }
        set.push(("NO_PROXY", EnvValue::Text("127.0.0.1,localhost,::1".into())));

        // Only the model-name variables can be in both lists; they are unset
        // exactly when they are not set.
        let unset: Vec<_> = ALWAYS_UNSET
            .iter()
            .copied()
            .filter(|name| !(MODEL_VARS.contains(name) && set.iter().any(|(key, _)| key == name)))
            .collect();
        let digest = digest(&set, &unset);
        Self { set, unset, digest }
    }

    #[must_use]
    pub fn set(&self) -> &[(&'static str, EnvValue)] {
        &self.set
    }

    #[must_use]
    pub fn unset(&self) -> &[&'static str] {
        &self.unset
    }

    /// sha256 (lowercase hex) of the canonical JSON of everything but the
    /// token. `reload` compares it to decide whether LISA restarts.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The model-name variables only, for `GET /v2/models/routes` `lisa_env`.
    #[must_use]
    pub fn model_vars(&self) -> BTreeMap<&'static str, &str> {
        self.set
            .iter()
            .filter(|(key, _)| MODEL_VARS.contains(key))
            .filter_map(|(key, value)| match value {
                EnvValue::Text(text) => Some((*key, text.as_str())),
                EnvValue::GatewayToken => None,
            })
            .collect()
    }

    /// Every variable name this environment controls (set or unset). T11's
    /// shims remove these before running a program outside the executor
    /// (T11 §4.8.4, list `S`).
    pub fn controlled_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.set
            .iter()
            .map(|(key, _)| *key)
            .chain(self.unset.iter().copied())
    }

    /// The `set` list with the token substituted, for the spawn request
    /// that starts LISA. The result's `Debug` hides the token; the copies it
    /// holds are ordinary strings (only `IssuedToken` is zeroized).
    #[must_use]
    pub fn resolve(&self, token: &str) -> ResolvedEnv {
        ResolvedEnv(
            self.set
                .iter()
                .map(|(key, value)| match value {
                    EnvValue::Text(text) => (*key, text.clone(), false),
                    EnvValue::GatewayToken => (*key, token.to_owned(), true),
                })
                .collect(),
        )
    }
}

/// LISA's model environment with the token in place.
pub struct ResolvedEnv(Vec<(&'static str, String, bool)>);

impl ResolvedEnv {
    /// `(name, value)` pairs in `set` order.
    pub fn pairs(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.0.iter().map(|(key, value, _)| (*key, value.as_str()))
    }
}

impl fmt::Debug for ResolvedEnv {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_map()
            .entries(self.0.iter().map(|(key, value, token)| {
                (
                    *key,
                    if *token {
                        "<gateway token>"
                    } else {
                        value.as_str()
                    },
                )
            }))
            .finish()
    }
}

fn digest(set: &[(&'static str, EnvValue)], unset: &[&'static str]) -> String {
    let mut values = serde_json::Map::new();
    let mut token_keys = Vec::new();
    for (key, value) in set {
        match value {
            EnvValue::Text(text) => {
                values.insert((*key).to_owned(), Value::String(text.clone()));
            }
            EnvValue::GatewayToken => token_keys.push(*key),
        }
    }
    let document = json!({"set": values, "token": token_keys, "unset": unset});
    hex::encode(&Sha256::digest(
        canonical_json::to_string(&document).as_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{BUILTIN_PROVIDERS, compile_models};
    use crate::secrets::SecretIndex;

    fn models(routes: &str) -> CompiledModels {
        compile_models(
            BUILTIN_PROVIDERS,
            None,
            Some(&format!("schema = 1\n{routes}")),
            &SecretIndex::default(),
        )
        .unwrap()
        .0
    }

    fn deploy(listen: &str) -> GatewayDeploy {
        GatewayDeploy::new(
            listen,
            crate::config::SecretsConfig::default(),
            crate::config::GatewayConfig::default(),
        )
        .unwrap()
    }

    fn gateway() -> GatewayDeploy {
        deploy("127.0.0.1:7780")
    }

    const TOKEN: &str = "agw_0000000000000000000000000000000000000000000000000000000000000000";

    /// T05 §4.5.4, the `set` table and the `unset` list.
    #[test]
    fn the_environment_matches_the_documented_table() {
        let env = LisaModelEnv::build(
            &models(
                "[routes]\nchat = { provider = \"anthropic\", model = \"claude-strong-1\" }\n\
                 triage = { provider = \"anthropic\", model = \"claude-small-1\" }\n\
                 [fallback]\nstrong = [{ provider = \"openrouter\", model = \"vendor/model\" }, \
                 { provider = \"openai\", model = \"gpt-5\" }]\n",
            ),
            &gateway(),
        );
        let resolved: BTreeMap<_, _> = env
            .resolve(TOKEN)
            .pairs()
            .map(|(k, v)| (k, v.to_owned()))
            .collect();
        let expected: BTreeMap<&str, &str> = [
            ("ANTHROPIC_BASE_URL", "http://127.0.0.1:7780/anthropic"),
            ("ANTHROPIC_API_KEY", TOKEN),
            ("OPENAI_BASE_URL", "http://127.0.0.1:7780/openai"),
            ("OPENAI_API_KEY", TOKEN),
            ("GEMINI_BASE_URL", "http://127.0.0.1:7780/gemini"),
            ("GEMINI_API_KEY", TOKEN),
            ("LISA_BASE_URL", "http://127.0.0.1:7780/compat/_auto"),
            ("LISA_API_KEY", TOKEN),
            ("LISA_MODEL", "claude-strong-1"),
            ("LISA_MODEL_SMALL", "claude-small-1"),
            ("LISA_MODEL_FALLBACK", "@openrouter/vendor/model,gpt-5"),
            ("NO_PROXY", "127.0.0.1,localhost,::1"),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            resolved
                .iter()
                .map(|(k, v)| (*k, v.as_str()))
                .collect::<BTreeMap<_, _>>(),
            expected
        );
        assert_eq!(env.unset(), &ALWAYS_UNSET[..31]);
        for preset in ["XAI_API_KEY", "MOONSHOT_API_KEY", "DEEPSEEK_API_KEY"] {
            assert!(
                !resolved.contains_key(preset),
                "{preset} must never carry the token"
            );
        }
    }

    /// T11 §4.2.3 takes this environment as given: the gateway's set and
    /// unset variables fit the `lisa` service's own environment (none
    /// replaces a fixed variable, none is one LISA must never see), with
    /// routes and without.
    #[test]
    fn the_environment_fits_the_lisa_service() {
        let paths = andromeda_core::paths::Paths::for_layout(
            &andromeda_core::paths::InstallLayout::LinuxFhs,
        )
        .unwrap();
        let web_token = "0123456789abcdef".repeat(4);
        for routes in [
            "[routes]\nchat = { provider = \"anthropic\", model = \"claude-strong-1\" }\n\
             triage = { provider = \"anthropic\", model = \"claude-small-1\" }\n\
             [fallback]\nstrong = [{ provider = \"openai\", model = \"gpt-5\" }]\n",
            "",
        ] {
            let env = LisaModelEnv::build(&models(routes), &gateway());
            let set: Vec<(String, String)> = env
                .resolve(TOKEN)
                .pairs()
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .collect();
            let service =
                andromeda_lisa::launch::environment(&paths, &set, env.unset(), &web_token)
                    .unwrap_or_else(|error| panic!("{routes:?}: {error}"));
            for (key, value) in &set {
                assert_eq!(service.get(key), Some(value), "{key}");
            }
            for key in env.unset() {
                assert!(!service.contains_key(*key), "{key}");
            }
        }
    }

    /// T05 §6 Golden: `LisaModelEnv`, with the token as a placeholder.
    #[test]
    fn the_environment_shape_is_locked() {
        #[derive(serde::Serialize)]
        struct View<'a> {
            set: Vec<(&'a str, &'a str)>,
            unset: &'a [&'a str],
            digest: &'a str,
        }
        let env = LisaModelEnv::build(
            &models(
                "[routes]\nchat = { provider = \"anthropic\", model = \"claude-strong-1\" }\n\
                 triage = { provider = \"anthropic\", model = \"claude-small-1\" }\n",
            ),
            &gateway(),
        );
        let set: Vec<_> = env
            .set()
            .iter()
            .map(|(key, value)| match value {
                EnvValue::Text(text) => (*key, text.as_str()),
                EnvValue::GatewayToken => (*key, "<gateway token>"),
            })
            .collect();
        crate::golden::assert_golden(
            "lisa_model_env",
            &View {
                set,
                unset: env.unset(),
                digest: env.digest(),
            },
        );
    }

    #[test]
    fn small_defaults_to_strong_and_no_routes_unsets_the_model_vars() {
        let env = LisaModelEnv::build(
            &models("[routes]\nchat = { provider = \"xai\", model = \"grok-4\" }\n"),
            &gateway(),
        );
        let vars = env.model_vars();
        assert_eq!(vars.get("LISA_MODEL"), Some(&"@xai/grok-4"));
        assert_eq!(vars.get("LISA_MODEL_SMALL"), Some(&"@xai/grok-4"));
        assert!(env.unset().contains(&"LISA_MODEL_FALLBACK"));

        let empty = LisaModelEnv::build(&models(""), &gateway());
        assert!(empty.model_vars().is_empty());
        for var in MODEL_VARS {
            assert!(empty.unset().contains(&var), "{var}");
        }
    }

    #[test]
    fn the_digest_ignores_the_token_and_tracks_routes() {
        let routes = "[routes]\nchat = { provider = \"anthropic\", model = \"claude-a\" }\n";
        let first = LisaModelEnv::build(&models(routes), &gateway());
        let again = LisaModelEnv::build(&models(routes), &gateway());
        assert_eq!(first.digest(), again.digest());
        assert_eq!(first.digest().len(), 64);
        assert_ne!(
            first.resolve(TOKEN).pairs().collect::<Vec<_>>(),
            first
                .resolve(&TOKEN.replace('0', "1"))
                .pairs()
                .collect::<Vec<_>>()
        );

        let changed = LisaModelEnv::build(
            &models("[routes]\nchat = { provider = \"anthropic\", model = \"claude-b\" }\n"),
            &gateway(),
        );
        assert_ne!(first.digest(), changed.digest());
        let moved = LisaModelEnv::build(&models(routes), &deploy("127.0.0.1:7781"));
        assert_ne!(first.digest(), moved.digest());
    }

    #[test]
    fn the_token_is_absent_until_resolved() {
        let env = LisaModelEnv::build(&models(""), &gateway());
        let rendered = format!("{env:?} {:?}", env.resolve(TOKEN));
        assert!(!rendered.contains("agw_"), "{rendered}");
        assert!(rendered.contains("<gateway token>"), "{rendered}");
        assert!(
            env.model_vars()
                .values()
                .all(|value| !value.contains("agw_"))
        );
        let names: Vec<_> = env.controlled_names().collect();
        for name in [
            "ANTHROPIC_API_KEY",
            "LISA_API_KEY",
            "XAI_API_KEY",
            "HTTPS_PROXY",
        ] {
            assert!(names.contains(&name), "{name}");
        }
    }

    /// Review of #106: the token travels in plain HTTP, so the base URLs can
    /// only ever name the loopback gateway; `build` takes a `GatewayDeploy`,
    /// which cannot hold anything else.
    #[test]
    fn base_urls_always_point_at_the_loopback_gateway() {
        for listen in ["127.0.0.1:7780", "[::1]:7780"] {
            let env = LisaModelEnv::build(&models(""), &deploy(listen));
            for (key, value) in env.resolve(TOKEN).pairs() {
                if key.ends_with("_BASE_URL") {
                    assert!(
                        value.starts_with(&format!("http://{listen}/")),
                        "{key}={value}"
                    );
                }
            }
        }
        assert!(
            GatewayDeploy::new(
                "10.0.0.1:7780",
                crate::config::SecretsConfig::default(),
                crate::config::GatewayConfig::default()
            )
            .is_err()
        );
    }
}
