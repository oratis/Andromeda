//! LISA integration contracts for Andromeda (T11).
//!
//! This crate is the Rust side of `integrations/lisa`: pure data and file
//! layout code shared by the daemon's LISA supervisor (T04), the capability
//! store (T08) and the `andromeda` CLI's `gate` and `lisa-shim` (T10, T11).
//!
//! - [`layout`]: the authoritative list of tracked `LISA_HOME` paths with
//!   their category, ring, kind, ownership and restart effect (T11 §4.12).
//! - [`prepare`]: creates and repairs the structural and Ring 0 parts of
//!   `LISA_HOME` before LISA starts (preflight P2 and the fixed part of P3).
//! - [`plugin`]: renders the `andromeda` LISA plugin (hooks, MCP
//!   registration) and materializes it into `plugins/andromeda/` (P3), and
//!   writes the six system skills into `skills/andromeda-*/` (T11-13).
//! - [`launch`]: the built-in `lisa` service's command line and
//!   environment, and preflight P1 and P5 (T11 §4.2.2–§4.2.4).
//! - [`schedule`]: the scheduler's `lisa_heartbeat` and `lisa_prompt`
//!   runs: command line, environment, birth check (T11 §4.3).

pub mod launch;
pub mod layout;
pub mod plugin;
pub mod prepare;
pub mod schedule;

pub use layout::{
    Account, Category, Classification, Ownership, PathError, Restart, classify, valid_skill_slug,
};
pub use plugin::{
    CALL_TTL_SECONDS_RANGE, DEFAULT_CALL_TTL_SECONDS, HookProfile, HookTiming, MaterializeReport,
    P3Inputs, PluginError, PluginFile, PluginTemplates, SYSTEM_SKILLS, check_call_ttl_seconds,
    materialize, materialize_skills, p3, p3_files, render,
};
pub use prepare::{
    Owners, PrepareError, PrepareReport, SEED_DIRS, Seeded, prepare_lisa_home, seed_files,
};
