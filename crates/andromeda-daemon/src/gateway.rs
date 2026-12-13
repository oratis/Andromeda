//! What startup steps 10–11 (the model gateway and LISA's token; Track C,
//! T05) hand to step 13 (T04 §4.3): an environment for each start of
//! `lisa`, resolved with a token issued for that start.

use std::sync::Arc;

pub use crate::supervisor::BoxFut;

/// LISA's environment for one start (T11 §4.2.3): T05's `LisaModelEnv`
/// resolved with a token issued for this start, and the kernel secret
/// `lisa_web_token`.
#[derive(Clone, PartialEq, Eq)]
pub struct LisaEnv {
    pub set: Vec<(String, String)>,
    pub unset: Vec<String>,
    pub web_token: String,
}

impl std::fmt::Debug for LisaEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.set.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("LisaEnv")
            .field("set", &names)
            .field("unset", &self.unset)
            .finish_non_exhaustive()
    }
}

/// Steps 10–11's part for step 13.
pub trait LisaEnvSource: Send + Sync + 'static {
    /// Before **every** start of `lisa`: a new gateway token (the previous
    /// one revoked) and the model environment resolved with it.
    ///
    /// # Errors
    /// The gateway cannot issue one now: that start waits (not a crash).
    fn for_next_start(&self) -> BoxFut<'_, Result<LisaEnv, String>>;

    /// LISA stopped, failed or is held (T11 §4.2.2): revoke the token the
    /// last [`LisaEnvSource::for_next_start`] issued. Idempotent; called
    /// after every attempt, also when none was issued.
    ///
    /// # Errors
    /// The revocation could not be recorded.
    fn revoke(&self) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// Until steps 10–11 land: no gateway, so LISA does not start.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoGateway;

impl LisaEnvSource for NoGateway {
    fn for_next_start(&self) -> BoxFut<'_, Result<LisaEnv, String>> {
        Box::pin(async { Err("the model gateway is not started (steps 10–11)".into()) })
    }
}

/// Steps 10–11's result for step 13.
#[derive(Clone)]
pub struct GatewayStart {
    pub lisa: Arc<dyn LisaEnvSource>,
}

impl std::fmt::Debug for GatewayStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayStart").finish_non_exhaustive()
    }
}

impl GatewayStart {
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            lisa: Arc::new(NoGateway),
        }
    }
}
