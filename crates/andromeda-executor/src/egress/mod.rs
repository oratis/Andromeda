//! Controlled egress (T06 §4.9.3): per-spawn proxy credentials and the
//! proxy that shares `127.0.0.1:7780` with T05's model gateway.

pub mod addr;
pub mod credentials;
pub mod proxy;

pub use credentials::{CredentialKind, CredentialTable, EgressGrant, EgressStats, Holder};
pub use proxy::{
    Decision, EgressPolicy, EgressProxy, Resolver, Route, SystemResolver, Timeouts, route,
};
