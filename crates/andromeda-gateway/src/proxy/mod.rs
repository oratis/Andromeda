//! The gateway's HTTP side (T05 §4.6, T05-7): the shared listener with its
//! hand-off to the egress proxy, and G1–G9 of the request pipeline.

pub mod auth;
pub mod body;
pub mod handoff;
pub mod own_origin;
pub mod refusal;
pub mod route;
pub mod server;

pub use auth::{PeerUid, ProcNetTcp};
pub use handoff::{ConnectionSlot, Handoff};
pub use refusal::Refusal;
pub use route::{ProviderRef, RouteKind, Target};
pub use server::{Admitted, Forward, Gateway, GatewayBody, GatewayParts, refusal_response};
