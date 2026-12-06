//! The gateway's upstream side (T05 §4.6.5–§4.6.7, T05-8): trust roots,
//! the address filter, pooled HTTP/1.1 connections, header rewriting, and
//! the streamed response with its deadlines and usage tap.

pub mod body;
pub mod client;
pub mod forward;
pub mod headers;
pub mod resolve;
pub mod roots;

pub use body::{NoTap, Outcome, StopSwitch, Tap};
pub use client::Client;
pub use forward::{MakeTap, TapFactory, TapRequest, TappedForward, Upstream};
pub use resolve::{Resolve, SystemResolver};
pub use roots::Roots;
