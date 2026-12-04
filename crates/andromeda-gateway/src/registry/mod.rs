//! Provider registry, routes and pricing (T05 §4.4, §4.5).
//!
//! Everything here is a pure function of configuration text: T08 calls it to
//! validate a proposed change, and the gateway calls it at startup and on
//! every generation switch.

pub mod addr;
pub mod family;
pub mod pricing;
pub mod providers;
pub mod url;

pub use family::Family;
pub use pricing::{PriceRow, Pricing, Unpriced};
pub use providers::{
    AuthTemplate, CompiledProviders, ModelPattern, NetworkClass, ProbeSpec, Provider,
    ProviderLimits, ProviderSource, Suggested, compile_providers,
};

use std::fmt;

use andromeda_core::ProviderId;
use thiserror::Error;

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
