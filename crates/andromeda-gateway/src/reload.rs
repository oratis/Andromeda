//! Installing a new generation's model configuration (T05 §4.1 `reload`,
//! T05-14).
//!
//! New requests take the new registry, routes and budgets at once;
//! requests in flight finish on the generation they started with (each
//! `Admitted` holds its own snapshot, §4.13). The outcome says whether
//! LISA's model environment changed, by its digest (§4.5.4): T04 restarts
//! `lisa` only then. The probe cache needs nothing: its key is the
//! registry a result was made with (held while cached), so the new
//! generation never sees the old one's results, even from a probe still
//! running across the reload (#213 review). Per-provider permits under an
//! old limit drain on their own (`Metering`).

use std::sync::Arc;

use crate::config::GatewayDeploy;
use crate::meter::{Budgets, Metering};
use crate::proxy::Gateway;
use crate::registry::{CompiledModels, LisaModelEnv};

/// What a reload changed for LISA.
#[derive(Debug, Clone)]
pub struct ReloadOutcome {
    /// LISA's model environment for the new generation.
    pub lisa_env: LisaModelEnv,
    /// Whether it differs from the one LISA runs with: restart `lisa`.
    pub lisa_env_changed: bool,
}

/// Installs `models` and `budgets`. `running_digest` is the digest of the
/// environment LISA was started with.
#[must_use]
pub fn reload(
    gateway: &Gateway,
    metering: &Metering,
    deploy: &GatewayDeploy,
    running_digest: &str,
    models: CompiledModels,
    budgets: Budgets,
) -> ReloadOutcome {
    let lisa_env = LisaModelEnv::build(&models, deploy);
    let lisa_env_changed = lisa_env.digest() != running_digest;
    gateway.set_models(Arc::new(models));
    metering.set_budgets(budgets);
    ReloadOutcome {
        lisa_env,
        lisa_env_changed,
    }
}
