//! `andromeda state export|import` (T10 §4.6.9, F07 §5.3; T10-18): the
//! state volume to one archive and back, offline, under `kernel/.lock`.
//!
//! - [`export`]: what F07 §5.3 lists (the generation store, the audit log,
//!   the usage ledger, the v0.1 task records, LISA's home without its
//!   sessions and credentials; LISA's sessions and the workspace on
//!   request), read as root by descriptor only, never following a link.
//!   `state.exported` is appended first; the ledger goes up to its verified
//!   head; the generation store is verified under its lock.
//! - [`import`]: stage the archive under `$ANDROMEDA_HOME/.import-<id>/`,
//!   verify everything there (the tree digest, every object's name, the
//!   generation store, the audit archive's chain, the ledger's chain, every
//!   record parsed with this release's types, the versions), mark the
//!   current generation pending review, append `state.imported`, then put
//!   it in place under a journal that a rerun finishes.
//!
//! Secrets never travel (v0.2): `kernel/secrets/`, `kernel/keys/` and the
//! LISA credential files of [`lisa_exclusion`] are never read into an
//! archive; `EXPORT.json` lists only the secrets' names.

mod fsx;

pub mod export;
pub mod import;

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// `EXPORT.json`'s `format`.
pub const FORMAT: &str = "andromeda-state-export";
/// The archive format this release writes and reads.
pub const FORMAT_VERSION: u32 = 1;
/// The archive's single top-level directory.
pub const TOP: &str = "andromeda-state";
/// The archive's first entry.
pub const EXPORT_JSON: &str = "EXPORT.json";

/// What an archive holds (`EXPORT.json`'s `includes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Include {
    Generations,
    Audit,
    Usage,
    Tasks,
    Lisa,
    /// LISA's conversations (`lisa/sessions/`, `lisa/users/*/sessions/`).
    Sessions,
    Workspace,
}

/// `EXPORT.json` (F07 §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportInfo {
    pub format: String,
    pub format_version: u32,
    pub export_id: uuid::Uuid,
    pub created_at: DateTime<Utc>,
    pub andromeda_version: String,
    pub volume_schema: u32,
    pub includes: Vec<Include>,
    pub generations: GenerationsInfo,
    /// `None` with `--no-audit`.
    pub audit: Option<AuditInfo>,
    pub usage: UsageInfo,
    /// The source's last recorded posture, for the operator (no check is
    /// made on import: the posture is determined at the next start).
    pub posture: Option<serde_json::Value>,
    /// Names only, to say which keys to enter again.
    pub secret_names: Vec<String>,
    /// What was left out, as a count of files per class.
    pub excluded: BTreeMap<Excluded, u64>,
    /// Regular files in the archive, `EXPORT.json` aside.
    pub files: u64,
    pub bytes: u64,
    /// F07 §5.2: sha256 over `"<sha256>  <mode>  <size>  <path>\n"` for
    /// every regular file but `EXPORT.json`, in path order.
    pub tree_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationsInfo {
    pub count: u64,
    pub current: Option<u64>,
    pub good: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditInfo {
    pub records: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    /// The hash of the last record's line (the next record's `prev`).
    pub tail_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageInfo {
    pub records: u64,
    pub last_seq: u64,
}

/// A class of files left out of an export, counted in `EXPORT.json` and
/// the output (never the paths of credentials).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Excluded {
    /// LISA's secret store (`warden/…`).
    LisaSecretStore,
    /// LISA's session secret and device pairing.
    LisaPairing,
    /// LISA's accounts and sign-in.
    LisaAccounts,
    /// LISA's push registrations.
    LisaPush,
    /// Plaintext tokens of LISA's connectors.
    LisaTokens,
    /// LISA's fleet identity.
    LisaFleet,
    /// LISA's `config.env`.
    LisaConfig,
    /// LISA's conversations, without `--include sessions`.
    LisaSessions,
    /// `kernel/audit/quarantine/`.
    AuditQuarantine,
    /// Locks and interrupted writes of the generation store, the task
    /// store and the ledger.
    Scratch,
    /// Ledger day files a compaction already folded into the snapshot.
    LedgerFolded,
    /// A symbolic link, a hard link or a special file in LISA's files or
    /// the workspace: skipped and counted, never followed (#424 review).
    /// Under `kernel/` and in the store one refuses the export.
    Link,
}

/// What a target's `lisa/` holds beyond what `rescue factory-reset --level
/// lisa` leaves (the tracked paths, `config.env`, `.home/`): counted by
/// class for the refusal, never named (#424 review, the coordinator's
/// ruling).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LisaClass {
    /// `session-secret`, `remote-link.json`.
    Pairing,
    /// `devices.json`.
    Devices,
    /// `warden/`.
    WardenStore,
    /// `accounts.json`, `otp.json`.
    Accounts,
    /// `memory/`.
    Memory,
    /// `sessions/`.
    Sessions,
    /// Push registrations, connector tokens, the fleet identity.
    OtherCredentials,
    /// `warden/rules.json` no longer as andromedad's first start seeds it.
    WardenRules,
    /// A placeholder andromedad's first start writes (`mcp.json`,
    /// `channels.json`, `heartbeat.json`) since changed, and no generation
    /// tracks it.
    Settings,
    /// What andromedad's start writes under `plugins/andromeda/` (and the
    /// system skills) no longer as it renders it: a file changed, added or
    /// missing.
    Plugins,
    /// Anything else no generation tracks.
    Other,
}

impl LisaClass {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Pairing => "pairing",
            Self::Devices => "devices",
            Self::WardenStore => "warden_store",
            Self::Accounts => "accounts",
            Self::Memory => "memory",
            Self::Sessions => "sessions",
            Self::OtherCredentials => "other_credentials",
            Self::WardenRules => "warden_rules",
            Self::Settings => "settings",
            Self::Plugins => "plugins",
            Self::Other => "other",
        }
    }

    /// The class of `rel`, a path under `LISA_HOME` (also under each
    /// `users/*/`).
    #[must_use]
    pub fn of(rel: &str) -> Self {
        let within = |item: &str, path: &str| {
            path == item || path.strip_prefix(item).is_some_and(|r| r.starts_with('/'))
        };
        let mut levels = vec![rel];
        if let Some(user) = rel.strip_prefix("users/")
            && let Some((name, below)) = user.split_once('/')
            && !name.is_empty()
        {
            levels.push(below);
        }
        for path in levels {
            for (item, class) in [
                ("session-secret", Self::Pairing),
                ("remote-link.json", Self::Pairing),
                ("devices.json", Self::Devices),
                ("warden", Self::WardenStore),
                ("accounts.json", Self::Accounts),
                ("otp.json", Self::Accounts),
                ("memory", Self::Memory),
                ("sessions", Self::Sessions),
            ] {
                if within(item, path) {
                    return class;
                }
            }
            if let Some((_, class)) = LISA_CREDENTIALS.iter().find(|(item, _)| within(item, path))
                && *class != Excluded::LisaConfig
            {
                return Self::OtherCredentials;
            }
        }
        Self::Other
    }
}

/// The LISA files that hold credentials or pairing state (T11 §4.12.1,
/// Track C's list from LISA 016c44cf, #420): never exported, with or
/// without `--include sessions`, at `LISA_HOME` and under every `users/*/`.
/// T11's list to extend.
const LISA_CREDENTIALS: &[(&str, Excluded)] = &[
    ("warden/secret.key", Excluded::LisaSecretStore),
    ("warden/secrets.enc.json", Excluded::LisaSecretStore),
    ("warden/secrets.index.json", Excluded::LisaSecretStore),
    ("warden/digest.key", Excluded::LisaSecretStore),
    (
        "warden/game-library/snapshot.key",
        Excluded::LisaSecretStore,
    ),
    (
        "warden/game-library/snapshots.enc.json",
        Excluded::LisaSecretStore,
    ),
    ("session-secret", Excluded::LisaPairing),
    ("devices.json", Excluded::LisaPairing),
    ("remote-link.json", Excluded::LisaPairing),
    ("accounts.json", Excluded::LisaAccounts),
    ("otp.json", Excluded::LisaAccounts),
    ("push.json", Excluded::LisaPush),
    ("live-activities.json", Excluded::LisaPush),
    ("sense/social/connector-accounts.json", Excluded::LisaTokens),
    ("mail/secrets.json", Excluded::LisaTokens),
    ("fleet/identity.key", Excluded::LisaFleet),
    ("fleet/identity.enc.json", Excluded::LisaFleet),
    ("fleet/identity.index.json", Excluded::LisaFleet),
    ("config.env", Excluded::LisaConfig),
];

/// Whether `rel`, a path under `LISA_HOME` as walked (no link is ever
/// followed, so this is the path itself), is left out of an export, and as
/// what: a credential file of the list above, at `LISA_HOME` or under one
/// `users/<name>/` (or anything below one, should it be a directory),
/// always; LISA's conversations (`sessions/`, at both levels) unless
/// `include_sessions`.
#[must_use]
pub fn lisa_exclusion(rel: &str, include_sessions: bool) -> Option<Excluded> {
    let within = |item: &str, path: &str| {
        path == item || path.strip_prefix(item).is_some_and(|r| r.starts_with('/'))
    };
    let mut levels = vec![rel];
    if let Some(user) = rel.strip_prefix("users/")
        && let Some((name, below)) = user.split_once('/')
        && !name.is_empty()
    {
        levels.push(below);
    }
    for path in levels {
        if let Some((_, class)) = LISA_CREDENTIALS.iter().find(|(item, _)| within(item, path)) {
            return Some(*class);
        }
        if !include_sessions && within("sessions", path) {
            return Some(Excluded::LisaSessions);
        }
    }
    None
}

/// Every credential path of the list, for tests and the documentation.
#[must_use]
pub fn lisa_credential_paths() -> Vec<&'static str> {
    LISA_CREDENTIALS.iter().map(|(p, _)| *p).collect()
}

/// The accounts of the deployment (`[accounts]`): files are owned by role,
/// and an archive records the role, never a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accounts {
    pub kernel: Id,
    pub harness: Id,
    pub tool: Id,
    /// `[accounts] workspace_group`.
    pub workspace_gid: u32,
}

/// A uid and its primary gid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Id {
    pub uid: u32,
    pub gid: u32,
}

/// An owner role, as an archive entry names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Kernel,
    Harness,
    Tool,
}

impl Role {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Harness => "harness",
            Self::Tool => "tool",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "kernel" => Some(Self::Kernel),
            "harness" => Some(Self::Harness),
            "tool" => Some(Self::Tool),
            _ => None,
        }
    }
}

/// Why an export or import stopped. [`StateError::kind`] maps it to the
/// CLI's exit codes (Track C's table).
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error(transparent)]
    Lock(#[from] andromeda_runtime::audit_offline::LockError),
    #[error("I/O error on {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    /// The archive, or the volume being exported, fails a check.
    #[error("{0}")]
    Verify(String),
    /// A format, release or schema this release does not take.
    #[error("{0}")]
    Version(String),
    /// The target volume is not one an import may replace.
    #[error("{0}")]
    Target(String),
    /// A migration or an import is in progress on the volume.
    #[error("{0}")]
    Pending(String),
    /// The audit record could not be written (and `--without-audit` was
    /// not given).
    #[error("{0}")]
    Audit(String),
    /// Something on the volume this tool will not read or write: a link, a
    /// device, a file of an unknown owner, a hard link.
    #[error("{0}")]
    Refused(String),
    /// The import is in place, but a last step did not finish (syncing the
    /// home directory, removing the renamed staging): not a refusal, and
    /// `state import --resume` finishes it.
    #[error("{0}")]
    Unfinished(String),
    /// The target's `lisa/` is not what `rescue factory-reset --level lisa`
    /// leaves: what it holds, by class and count. `--yes` does not
    /// override it.
    #[error("the target's lisa/ holds {}; run `sudo andromeda rescue factory-reset --level lisa` first", lisa_classes(.0))]
    LisaInUse(Vec<(LisaClass, u64)>),
}

fn lisa_classes(classes: &[(LisaClass, u64)]) -> String {
    classes
        .iter()
        .map(|(class, n)| format!("{} ({n})", class.name()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// What kind of failure, for the exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// 1.
    Runtime,
    /// 6: held lock, a target that is not empty, an import in progress.
    Conflict,
    /// 7: no volume (never started, for an export).
    NotFound,
    /// 8: the archive or the volume fails verification.
    Verification,
}

impl StateError {
    #[must_use]
    pub fn kind(&self) -> Kind {
        use andromeda_runtime::audit_offline::LockError;
        match self {
            Self::Lock(LockError::Held { .. })
            | Self::Target(_)
            | Self::Pending(_)
            | Self::LisaInUse(_) => Kind::Conflict,
            Self::Lock(LockError::Missing { .. }) => Kind::NotFound,
            Self::Verify(_) | Self::Version(_) => Kind::Verification,
            Self::Lock(LockError::Io { .. })
            | Self::Io { .. }
            | Self::Audit(_)
            | Self::Refused(_)
            | Self::Unfinished(_) => Kind::Runtime,
        }
    }

    fn io(path: &dyn fmt::Display) -> impl FnOnce(std::io::Error) -> Self + use<> {
        let path = path.to_string();
        move |source| Self::Io { path, source }
    }
}

/// Where an archive path may lead, and who owns it there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Area {
    Version,
    Generations,
    Audit,
    Usage,
    Tasks,
    Lisa,
    Workspace,
}

impl Area {
    /// The area of `rel` (a path below [`TOP`]), and its path within the
    /// area; `None` for anything F07 §5.3 does not let an archive hold.
    fn of(rel: &str) -> Option<(Self, &str)> {
        if rel == "VERSION" {
            return Some((Self::Version, ""));
        }
        for (prefix, area) in [
            ("generations", Self::Generations),
            ("kernel/audit", Self::Audit),
            ("kernel/usage", Self::Usage),
            ("kernel/tasks", Self::Tasks),
            ("lisa", Self::Lisa),
            ("workspace", Self::Workspace),
        ] {
            if rel == prefix {
                return Some((area, ""));
            }
            if let Some(rest) = rel.strip_prefix(prefix).and_then(|r| r.strip_prefix('/')) {
                return Some((area, rest));
            }
        }
        None
    }

    /// The roles that may own files here.
    fn allows(self, role: Role) -> bool {
        match self {
            Self::Lisa => matches!(role, Role::Kernel | Role::Harness),
            Self::Workspace => role == Role::Tool,
            _ => role == Role::Kernel,
        }
    }

    /// Whether the area is in the archive as `includes` says.
    fn included(self, includes: &[Include]) -> bool {
        let need = match self {
            Self::Version | Self::Generations => Include::Generations,
            Self::Audit => Include::Audit,
            Self::Usage => Include::Usage,
            Self::Tasks => Include::Tasks,
            Self::Lisa => Include::Lisa,
            Self::Workspace => Include::Workspace,
        };
        includes.contains(&need)
    }

    /// The most permission bits a file or directory may have here: what
    /// andromedad accepts under `kernel/` and in the store (0600 and 0700),
    /// no set-id or sticky bit on a file anywhere, setgid kept on LISA's and
    /// the workspace's directories (00 §3.3). Nothing in the workspace is
    /// writable by others (#424 review): an export leaves that bit out, an
    /// import refuses it.
    fn max_mode(self, dir: bool) -> u32 {
        match (self, dir) {
            (Self::Version, _) => 0o644,
            (Self::Lisa, true) => 0o2777,
            (Self::Lisa, false) => 0o777,
            (Self::Workspace, true) => 0o2775,
            (Self::Workspace, false) => 0o775,
            (_, true) => 0o700,
            (_, false) => 0o600,
        }
    }
}

/// Paths an archive never holds even inside an allowed area (F07 §5.3:
/// scratch of the store and the task store, the audit quarantine), and the
/// class they are counted as when an export leaves them out.
fn scratch(area: Area, rel: &str) -> Option<Excluded> {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    match area {
        Area::Generations => (rel == ".lock"
            || (name.starts_with('.')
                && (fsx::has_ext(name, "tmp") || fsx::has_ext(name, "pruned"))))
        .then_some(Excluded::Scratch),
        Area::Tasks | Area::Usage => name.starts_with('.').then_some(Excluded::Scratch),
        Area::Audit => (rel == "quarantine" || rel.starts_with("quarantine/"))
            .then_some(Excluded::AuditQuarantine),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Track C's rule (#420): each credential path is left out at
    /// `LISA_HOME` and under every `users/*/`, with or without
    /// `--include sessions`.
    #[test]
    fn every_credential_path_is_excluded_at_both_levels_whatever_the_flags() {
        for path in lisa_credential_paths() {
            for at in [
                path.to_owned(),
                format!("users/alice/{path}"),
                format!("users/b.c/{path}"),
            ] {
                for sessions in [false, true] {
                    assert!(
                        lisa_exclusion(&at, sessions).is_some_and(|c| c != Excluded::LisaSessions),
                        "{at} (sessions {sessions})"
                    );
                }
            }
        }
    }

    #[test]
    fn sessions_go_only_with_the_flag_and_other_files_always() {
        for at in ["sessions/a.json", "sessions", "users/alice/sessions/x"] {
            assert_eq!(
                lisa_exclusion(at, false),
                Some(Excluded::LisaSessions),
                "{at}"
            );
            assert_eq!(lisa_exclusion(at, true), None, "{at}");
        }
        for at in [
            "memory/notes.md",
            "warden/other.json",
            "devices.json.bak",
            "x/devices.json",
            "users/alice/memory.md",
            "users//devices.json",
            "users/alice/x/devices.json",
            "sessionsx",
        ] {
            assert_eq!(lisa_exclusion(at, false), None, "{at}");
        }
    }

    #[test]
    fn areas_and_scratch() {
        assert_eq!(
            Area::of("generations/objects/ab/cd"),
            Some((Area::Generations, "objects/ab/cd"))
        );
        assert_eq!(Area::of("kernel/audit"), Some((Area::Audit, "")));
        assert_eq!(Area::of("kernel/secrets/x"), None);
        assert_eq!(Area::of("kernel/sessions"), None);
        assert_eq!(Area::of("lisax"), None);
        assert_eq!(scratch(Area::Generations, ".lock"), Some(Excluded::Scratch));
        assert_eq!(
            scratch(Area::Generations, ".000017.tmp"),
            Some(Excluded::Scratch)
        );
        assert_eq!(scratch(Area::Generations, "000017/meta.json"), None);
        assert_eq!(
            scratch(Area::Audit, "quarantine/1/x"),
            Some(Excluded::AuditQuarantine)
        );
        assert!(Area::Lisa.allows(Role::Harness) && !Area::Usage.allows(Role::Harness));
    }
}
