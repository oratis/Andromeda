//! Readable startup failures (T04 §4.3, F07 §3.5).
//!
//! Every refusal names the startup step, a stable code, an exit status that
//! tells the supervisor whether a retry can help, and the operator's fix.

use std::fmt;

/// Startup steps. Numbers are referenced by F07 and must never be renumbered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Config = 1,
    Accounts = 2,
    StateVolume = 3,
    VolumeVersion = 4,
    SigningKey = 5,
    Audit = 6,
    Posture = 7,
    Generation = 8,
    Policy = 9,
    Gateway = 10,
    Tokens = 11,
    Listeners = 12,
    Supervisor = 13,
    Scheduler = 14,
}

impl Step {
    #[must_use]
    pub const fn number(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Config => "deployment config",
            Self::Accounts => "accounts",
            Self::StateVolume => "state volume",
            Self::VolumeVersion => "volume version",
            Self::SigningKey => "signing key",
            Self::Audit => "audit log",
            Self::Posture => "posture",
            Self::Generation => "generation",
            Self::Policy => "policy",
            Self::Gateway => "model gateway",
            Self::Tokens => "gateway token",
            Self::Listeners => "listeners",
            Self::Supervisor => "supervisor",
            Self::Scheduler => "scheduler",
        }
    }
}

/// sysexits codes. 65 and 78 mean a retry cannot help (F07 §3.5).
pub mod exit {
    pub const USAGE: u8 = 64;
    pub const DATA: u8 = 65;
    pub const UNAVAILABLE: u8 = 69;
    pub const TEMPFAIL: u8 = 75;
    pub const CONFIG: u8 = 78;
}

/// Stable failure codes and their exit status, from the F07 §3.5 table.
const CODES: &[(&str, Step, u8)] = &[
    ("config_unreadable", Step::Config, exit::CONFIG),
    ("config_permissions", Step::Config, exit::CONFIG),
    ("config_invalid", Step::Config, exit::CONFIG),
    ("core_dumps_on", Step::Config, exit::CONFIG),
    ("account_missing", Step::Accounts, exit::CONFIG),
    ("running_as_root", Step::Accounts, exit::CONFIG),
    ("tool_is_operator", Step::Accounts, exit::CONFIG),
    ("account_collision", Step::Accounts, exit::CONFIG),
    ("wrong_account", Step::Accounts, exit::CONFIG),
    ("instance_running", Step::StateVolume, exit::TEMPFAIL),
    ("volume_owner", Step::StateVolume, exit::DATA),
    ("kernel_permissions", Step::StateVolume, exit::DATA),
    ("volume_version_invalid", Step::VolumeVersion, exit::DATA),
    ("volume_unversioned", Step::VolumeVersion, exit::DATA),
    ("volume_too_new", Step::VolumeVersion, exit::DATA),
    ("import_pending", Step::VolumeVersion, exit::DATA),
    ("insufficient_space", Step::VolumeVersion, exit::DATA),
    ("migration_failed", Step::VolumeVersion, exit::DATA),
    ("signing_key_invalid", Step::SigningKey, exit::DATA),
    ("audit_unwritable", Step::Audit, exit::DATA),
    ("audit_chain_broken", Step::Audit, exit::DATA),
    ("storage_unreadable", Step::Audit, exit::DATA),
    ("posture_config_invalid", Step::Posture, exit::CONFIG),
    ("posture_unrecordable", Step::Posture, exit::DATA),
    ("no_usable_generation", Step::Generation, exit::DATA),
    ("boot_count_unwritable", Step::Generation, exit::DATA),
    ("builtin_policy_invalid", Step::Policy, exit::DATA),
    ("generation_policy_invalid", Step::Policy, exit::DATA),
    ("gateway_bind", Step::Gateway, exit::UNAVAILABLE),
    ("secrets_config_invalid", Step::Gateway, exit::CONFIG),
    ("secrets_unavailable", Step::Gateway, exit::DATA),
    ("builtin_providers_invalid", Step::Gateway, exit::DATA),
    ("sessions_unavailable", Step::Gateway, exit::DATA),
    ("socket_in_use", Step::Listeners, exit::TEMPFAIL),
];

/// The registered failure codes with their step and exit status.
#[must_use]
pub fn registered_codes() -> &'static [(&'static str, Step, u8)] {
    CODES
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupFailure {
    pub step: Step,
    pub code: &'static str,
    pub exit_code: u8,
    pub message: String,
    pub fix: String,
}

impl StartupFailure {
    /// # Panics
    /// When `code` is not registered for `step` in the F07 §3.5 table. Codes
    /// are compile-time constants, so this only fires on a programming error
    /// that the registry test catches.
    #[must_use]
    pub fn new(
        step: Step,
        code: &'static str,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        let exit_code = CODES
            .iter()
            .find(|(c, s, _)| *c == code && *s == step)
            .map_or_else(
                || panic!("unregistered startup failure code {code}"),
                |(_, _, exit)| *exit,
            );
        Self {
            step,
            code,
            exit_code,
            message: message.into(),
            fix: fix.into(),
        }
    }
}

impl fmt::Display for StartupFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "andromedad: startup failed at step {} ({}): {}\n  fix: {}",
            self.step.number(),
            self.step.label(),
            self.message,
            self.fix
        )
    }
}

impl std::error::Error for StartupFailure {}
