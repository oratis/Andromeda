//! Shape checks on a spawn request that need no profile, account database
//! or live-process table: H6, H7, the path form of H8, H10 and H11
//! (T06 §4.3.5). The helper runs them on receipt and the launcher reruns
//! them on the spec file, so both ends share this code.

use std::path::Path;

use andromeda_core::action::MAX_ARGV_BYTES;
use andromeda_core::normalized_absolute;
use thiserror::Error;

use super::{ErrorCode, OnDisconnect, SpawnKind, SpawnLimits, SpawnRequest};

/// Compile-time ceiling on `wall_seconds` and `cpu_seconds`, equal to T02's
/// built-in `[ceiling].exec`.
pub const HARD_MAX_SECONDS: u32 = 14_400;
/// Compile-time ceiling on `memory_bytes` (16 GiB).
pub const HARD_MAX_MEMORY_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Compile-time ceiling on `max_processes`.
pub const HARD_MAX_PROCESSES: u32 = 4096;
/// Largest number of environment entries (H7).
pub const MAX_ENV_ENTRIES: usize = 512;
/// Largest environment size, counting `NAME=value\0` for every entry (H7).
pub const MAX_ENV_BYTES: usize = 256 * 1024;
/// Largest label length in bytes.
pub const MAX_LABEL_BYTES: usize = 128;

/// A violated shape rule. `rule` is the number from T06 §4.3.5.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{rule}: {message}")]
pub struct ShapeError {
    pub rule: &'static str,
    pub code: ErrorCode,
    pub message: String,
}

fn invalid(rule: &'static str, message: impl Into<String>) -> ShapeError {
    ShapeError {
        rule,
        code: ErrorCode::InvalidRequest,
        message: message.into(),
    }
}

fn exceeded(message: impl Into<String>) -> ShapeError {
    ShapeError {
        rule: "H10",
        code: ErrorCode::LimitExceeded,
        message: message.into(),
    }
}

/// A path is accepted only in its lexically normalized absolute form, so
/// that every later comparison sees one spelling of it.
pub(crate) fn check_path(field: &str, path: &Path) -> Result<(), ShapeError> {
    // Compare spellings, not `Path` values: `Path` equality ignores `.`
    // components and trailing separators.
    let normalized = normalized_absolute(path);
    if normalized.as_ref().map(|p| p.as_os_str()) != Some(path.as_os_str())
        || path.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err(invalid(
            "H8",
            format!("{field} must be a normalized absolute path"),
        ));
    }
    Ok(())
}

pub(crate) fn valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= 128
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

pub(crate) fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_BYTES
        && label.bytes().all(|b| b.is_ascii_graphic())
}

/// H10: every limit within the compile-time ceilings.
///
/// # Errors
/// The first limit out of range.
pub(crate) fn check_limits(limits: &SpawnLimits) -> Result<(), ShapeError> {
    if limits.wall_seconds == 0 || limits.wall_seconds > HARD_MAX_SECONDS {
        return Err(exceeded("wall_seconds must be within 1..=14400"));
    }
    if limits
        .cpu_seconds
        .is_some_and(|s| s == 0 || s > HARD_MAX_SECONDS)
    {
        return Err(exceeded("cpu_seconds must be within 1..=14400"));
    }
    if limits
        .memory_bytes
        .is_some_and(|m| m == 0 || m > HARD_MAX_MEMORY_BYTES)
    {
        return Err(exceeded("memory_bytes must be within 1..=16 GiB"));
    }
    if limits
        .max_processes
        .is_some_and(|p| p == 0 || p > HARD_MAX_PROCESSES)
    {
        return Err(exceeded("max_processes must be within 1..=4096"));
    }
    Ok(())
}

impl SpawnRequest {
    /// Check every rule that depends only on the request itself.
    ///
    /// # Errors
    /// Returns the first violated rule in the order H6, H7, H8, H10, H11,
    /// then the stdio plan and the label checks (reported under H1).
    pub fn validate_shape(&self) -> Result<(), ShapeError> {
        // H6: program and arguments.
        if self.program.is_empty() || self.program.contains('\0') {
            return Err(invalid("H6", "program must be non-empty without NUL"));
        }
        if self.program.contains('/') {
            check_path("program", Path::new(&self.program))
                .map_err(|_| invalid("H6", "a program containing '/' must be absolute"))?;
        }
        let mut argv = 0_usize;
        for word in std::iter::once(&self.program).chain(&self.args) {
            if word.contains('\0') {
                return Err(invalid("H6", "arguments must not contain NUL"));
            }
            argv = argv.saturating_add(word.len()).saturating_add(1);
        }
        if argv > MAX_ARGV_BYTES {
            return Err(invalid("H6", "program and arguments exceed 128 KiB"));
        }

        // H7: environment.
        if self.env.len() > MAX_ENV_ENTRIES {
            return Err(invalid("H7", "more than 512 environment entries"));
        }
        let mut env = 0_usize;
        for (name, value) in &self.env {
            if !valid_env_name(name) {
                return Err(invalid("H7", format!("invalid environment name {name:?}")));
            }
            if value.contains('\0') {
                return Err(invalid(
                    "H7",
                    format!("environment value of {name} contains NUL"),
                ));
            }
            env = env
                .saturating_add(name.len())
                .saturating_add(value.len())
                .saturating_add(2);
        }
        if env > MAX_ENV_BYTES {
            return Err(invalid("H7", "environment exceeds 256 KiB"));
        }

        // H8 (shape only): containment in the profile is checked by the caller.
        check_path("cwd", &self.cwd)?;
        for root in &self.write_roots {
            check_path("write_roots", root)?;
        }
        for hidden in &self.hidden_paths {
            check_path("hidden_paths", hidden)?;
        }

        // H10: compile-time ceilings.
        check_limits(&self.limits)?;

        // H11: only services survive their connection, and never with a
        // terminal: a terminal is its connection's (T06-18), and a later
        // `attach` could not be told that its frames are `pty` frames.
        if self.on_disconnect == OnDisconnect::Detach && self.kind != SpawnKind::Service {
            return Err(invalid(
                "H11",
                "on_disconnect = detach requires kind = service",
            ));
        }
        if self.on_disconnect == OnDisconnect::Detach && self.stdio.names_pty() {
            return Err(invalid("H11", "a terminal requires on_disconnect = kill"));
        }

        // The stdio plan: per-stream modes, or one terminal for all three
        // streams with a size in 1..=4096 (decoding enforces the same).
        if !self.stdio.is_consistent() {
            return Err(invalid(
                "H1",
                "a terminal must be stdin, stdout and stderr alike, with rows and cols in 1..=4096",
            ));
        }

        if !valid_label(&self.label) {
            return Err(invalid(
                "H1",
                "label must be 1..=128 printable ASCII bytes without spaces",
            ));
        }
        Ok(())
    }
}
