//! Model gateway and secret broker for the Andromeda trust kernel (T05).
//!
//! Real provider keys live only inside the trust kernel. LISA receives a
//! loopback-only gateway token; every model request goes through a
//! credential-injecting reverse proxy on `127.0.0.1:7780`, which applies
//! admission, budgets, metering and audit on the way
//! (`docs/v0.2/dev/T05-gateway-secrets.md`).
//!
//! This crate is a library linked into `andromedad`. It owns:
//!
//! - the `[secrets]` and `[gateway]` sections of the deployment configuration
//!   ([`config`]); `andromedad` parses the file and embeds these types;
//! - the control-interface wire DTOs for its endpoints ([`wire`]);
//! - the secret store: values that cannot be printed, serialized or logged,
//!   the file backend with crash recovery, and the startup import
//!   ([`secrets`]).
//!
//! - the provider registry: built-in and generation layers, SSRF address
//!   classes, family route whitelists and the price table ([`registry`]).
//!
//! - routes, the LISA-side model names and the model environment injected
//!   into LISA ([`registry::compile_models`], [`registry::LisaModelEnv`]).
//!
//! - gateway tokens: issue, rotate, revoke, hash-only persistence and
//!   constant-time verification ([`token`]).
//!
//! - the listener and G1–G9 of the request pipeline: routing, the token,
//!   the body, and the hand-off of `CONNECT`/absolute-URI requests to the
//!   egress proxy ([`proxy`], T05-7). The upstream side (G10–G16) is a
//!   [`proxy::Forward`] supplied by `andromedad` (T05-8 onwards).
//!
//! - the upstream side: trust roots, the address filter, pooled
//!   connections, header rewriting and the streamed response
//!   ([`upstream`], T05-8).

pub mod audit;
pub mod config;
pub mod meter;
pub mod probe;
pub mod proxy;
pub mod registry;
pub mod reload;
pub mod secrets;
pub mod token;
pub mod upstream;
pub mod usage;
pub mod views;
pub mod wire;

#[cfg(test)]
pub(crate) mod golden;

pub use config::{
    BackendKind, ConfigError, GatewayConfig, GatewayDeploy, SecretsConfig, gateway_listen_addr,
};
pub use secrets::{
    FileBackend, ImportPlan, ImportReport, InvalidSecretValue, Pending, PutOutcome, RecoveryReport,
    SecretBackend, SecretError, SecretIndex, SecretMeta, SecretSource, SecretStore, SecretValue,
    import_dir, plan_import,
};
pub use token::{IssuedToken, TokenError, TokenLabel, TokenMatch, TokenStore, TokensLoad};
