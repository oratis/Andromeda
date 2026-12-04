//! Andromeda executor (T06): the only component that turns an authorized
//! `Action::Execute` into a process, and the only source of processes that
//! run as the `lisa` and `agent` accounts.
//!
//! The crate ships the `andromeda-sandbox` binary (privileged helper and
//! launcher) and the library half that `andromedad` links. Linux-specific
//! mechanisms are behind `cfg(target_os = "linux")` so the crate builds on
//! every development platform.

pub mod attest;
pub mod launcher;
pub mod profile;
pub mod proto;
pub mod spawner;
