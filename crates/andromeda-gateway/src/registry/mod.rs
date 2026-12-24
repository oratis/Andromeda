//! Provider registry, routes and pricing (T05 §4.4, §4.5).
//!
//! Everything here is a pure function of configuration text: T08 calls it to
//! validate a proposed change, and the gateway calls it at startup and on
//! every generation switch.

pub mod addr;
mod direction;
pub mod family;
pub mod lisa_env;
pub mod pricing;
pub mod providers;
pub mod routes;
pub mod url;

pub use direction::{DirectionReason, DirectionReport, models_direction};
pub use family::Family;
pub use lisa_env::{EnvValue, LisaModelEnv};
pub use pricing::{PriceRow, Pricing, Unpriced};
pub use providers::{
    AuthTemplate, CompiledProviders, ModelPattern, NetworkClass, ProbeSpec, Provider,
    ProviderLimits, ProviderSource, Suggested, compile_providers,
};
pub(crate) use routes::names_preset;
pub use routes::{
    AllowEntry, CompiledRoutes, FallbackTarget, Route, Tier, compile_routes, lisa_model,
};

use std::collections::BTreeSet;
use std::fmt;

use andromeda_core::ProviderId;
use serde::Serialize;
use thiserror::Error;

use crate::secrets::SecretIndex;

/// The shipped Ring 0 registry. T12 installs this file at
/// `Paths::builtin_providers()`; the daemon reads it from there.
pub const BUILTIN_PROVIDERS: &str = include_str!("../../builtin/providers.toml");

/// Which configuration file an error is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// `providers/builtin.toml`, Ring 0.
    Builtin,
    /// The generation's `models/providers.toml`, Ring 1.
    Overlay,
    /// The generation's `models/routes.toml`, Ring 1.
    Routes,
}

impl fmt::Display for Layer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Builtin => "providers/builtin.toml",
            Self::Overlay => "models/providers.toml",
            Self::Routes => "models/routes.toml",
        })
    }
}

/// A registry or route file that does not compile. T08 reports it as
/// `manifest_invalid` (V5).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{layer}: {location}{message}")]
pub struct ModelsError {
    pub layer: Layer,
    /// `provider "xai" field base_url: `, or empty for file-level errors.
    pub location: String,
    pub message: String,
}

impl ModelsError {
    pub(crate) fn new(layer: Layer, location: &str, message: impl Into<String>) -> Self {
        Self {
            layer,
            location: if location.is_empty() {
                String::new()
            } else {
                format!("{location}: ")
            },
            message: message.into(),
        }
    }

    pub(crate) fn provider(
        layer: Layer,
        id: &ProviderId,
        field: &str,
        message: impl Into<String>,
    ) -> Self {
        Self::new(
            layer,
            &format!("provider {:?} field {field}", id.as_str()),
            message,
        )
    }
}

/// A non-fatal observation about the configuration (shown by
/// `GET /v2/models/routes` and `andromeda doctor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub code: String,
    pub message: String,
}

/// The registry and routes of one generation, compiled together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledModels {
    providers: CompiledProviders,
    routes: CompiledRoutes,
}

impl CompiledModels {
    #[must_use]
    pub fn providers(&self) -> &CompiledProviders {
        &self.providers
    }

    #[must_use]
    pub fn routes(&self) -> &CompiledRoutes {
        &self.routes
    }

    /// `GatewayHandle::model_routes`: T02's `EnvelopeRequest.model_routes`.
    #[must_use]
    pub fn model_routes(&self) -> Vec<(ProviderId, Vec<String>)> {
        self.routes.model_grants()
    }
}

/// Compiles a generation's model configuration (T05 §4.1). Pure: T08 calls
/// it to validate a change without a running gateway.
///
/// `overlay` and `routes` are `None` when the generation has no such file.
///
/// # Errors
/// Returns the first [`ModelsError`] in the registry, then in the routes.
/// Warnings (a routed provider without a key, an embed route) are returned
/// as [`Finding`]s instead.
pub fn compile_models(
    builtin: &str,
    overlay: Option<&str>,
    routes: Option<&str>,
    secrets: &SecretIndex,
) -> Result<(CompiledModels, Vec<Finding>), ModelsError> {
    let providers = compile_providers(builtin, overlay)?;
    let (routes, findings) = compile_routes(routes, &providers, secrets)?;
    Ok((CompiledModels { providers, routes }, findings))
}

/// Upstream authorities of the enabled providers (T08 V9).
#[must_use]
pub fn upstream_hosts(models: &CompiledModels) -> BTreeSet<String> {
    models.providers.upstream_hosts()
}
