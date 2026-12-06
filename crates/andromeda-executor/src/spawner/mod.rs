//! The privileged helper `andromeda-sandbox spawner` and its client
//! (T06 §4.3, §4.4). The client and the protocol plumbing are portable;
//! the helper itself is Linux-only.

pub mod accounts;
pub mod client;
pub mod codec;
pub mod config;

#[cfg(target_os = "linux")]
mod apt;
#[cfg(target_os = "linux")]
pub mod apt_worker;
#[cfg(target_os = "linux")]
pub(crate) mod caps;
#[cfg(target_os = "linux")]
pub mod cgroup;
#[cfg(target_os = "linux")]
pub mod pf;
#[cfg(target_os = "linux")]
pub mod process;
#[cfg(target_os = "linux")]
mod pty;
#[cfg(target_os = "linux")]
mod selftest;
#[cfg(target_os = "linux")]
pub mod server;

pub use client::{
    ClientError, ControlEvent, ProcessConnection, ProcessControl, ProcessEvent, SpawnerClient,
};
