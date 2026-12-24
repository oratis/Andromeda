//! Deployment configuration `andromedad.toml` (T04 §4.2).
//!
//! The file is Ring 0: it ships with the image or is mounted read-only, it is
//! never part of a generation, and a conversation cannot change it. Every
//! table rejects unknown keys. Sections owned by other modules are carried as
//! raw tables and validated by their owners when they are wired in (T05 for
//! `[secrets]`, at step 10, and `[gateway]`, here; T06 for `[executor]`).

use std::fs::File;
use std::io::Read as _;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use andromeda_core::{InstallLayout, Paths, PathsConfig};
use serde::Deserialize;

use crate::startup::{StartupFailure, Step};

/// Largest accepted deployment file. The shipped file is about 2 KiB.
pub const MAX_CONFIG_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Cli,
    Gui,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentConfig {
    pub schema: u32,
    #[serde(default = "defaults::profile")]
    pub profile: Profile,
    #[serde(default)]
    pub accounts: Accounts,
    #[serde(default)]
    pub listen: Listen,
    #[serde(default)]
    pub spawner: Spawner,
    #[serde(default)]
    pub posture: PostureConfig,
    #[serde(default)]
    pub host_channel: HostChannel,
    #[serde(default)]
    pub supervisor: Supervisor,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub approvals: Approvals,
    #[serde(default)]
    pub paths: PathsSection,
    #[serde(default)]
    pub storage: Storage,
    #[serde(default)]
    pub sessions: Sessions,
    #[serde(default)]
    pub audit: Audit,
    #[serde(default)]
    pub usage: UsageConfig,
    /// T05 validates these keys.
    #[serde(default)]
    pub secrets: toml::Table,
    /// T05 validates these keys.
    #[serde(default)]
    pub gateway: toml::Table,
    /// T06 validates these keys.
    #[serde(default)]
    pub executor: toml::Table,
}

mod defaults {
    use super::Profile;
    pub fn profile() -> Profile {
        Profile::Cli
    }
}

macro_rules! section {
    ($(#[$m:meta])* $name:ident { $($(#[$fm:meta])* $field:ident : $ty:ty = $default:expr),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
        #[serde(deny_unknown_fields, default)]
        pub struct $name { $($(#[$fm])* pub $field: $ty),+ }
        impl Default for $name {
            fn default() -> Self { Self { $($field: $default),+ } }
        }
    };
}

section!(
    /// Account and group names. Code resolves them at start; IDs are never fixed (00 §2.2).
    Accounts {
        kernel: String = "andromeda".into(),
        harness: String = "lisa".into(),
        tool: String = "agent".into(),
        operators_group: String = "andromeda-operators".into(),
        workspace_group: String = "andromeda-ws".into(),
    }
);

section!(
    /// Listeners. An absent `control` takes the layout's path. The
    /// read-only `viewer` listener is off unless `viewer` names its socket
    /// (v0.2.0, coordinator 2026-12-06: it is 0666 and unauthenticated); an
    /// empty `viewer` or `legacy_tasks_tcp` is off too.
    Listen {
        control: Option<PathBuf> = None,
        viewer: Option<String> = None,
        gateway: String = "127.0.0.1:7780".into(),
        legacy_tasks_tcp: String = String::new(),
    }
);

section!(
    /// Read by the privileged helper; `andromedad` only needs the socket (T06 §5).
    Spawner {
        socket: Option<PathBuf> = None,
        egress_filter: String = "auto".into(),
        allow_root_package_manager: RootPackageManager = RootPackageManager::Auto,
        cgroup_base: String = "auto".into(),
        // The helper's apt journal (T06 §4.4.3); only the helper reads it.
        state_dir: Option<PathBuf> = None,
    }
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootPackageManager {
    Auto,
    Enabled,
    Disabled,
}

impl<'de> Deserialize<'de> for RootPackageManager {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Flag(bool),
            Word(String),
        }
        match Raw::deserialize(d)? {
            Raw::Flag(true) => Ok(Self::Enabled),
            Raw::Flag(false) => Ok(Self::Disabled),
            Raw::Word(w) if w == "auto" => Ok(Self::Auto),
            Raw::Word(w) => Err(serde::de::Error::custom(format!(
                "expected \"auto\", true or false, found \"{w}\""
            ))),
        }
    }
}

section!(
    /// Posture inputs that can only tighten the probed result (T07).
    PostureConfig {
        personal_mounts: Vec<PathBuf> = Vec::new(),
        force_kind: String = String::new(),
        memory_limit_bytes: u64 = 0,
    }
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostChannelKind {
    None,
    Vsock,
    Token,
}

section!(HostChannel {
    kind: HostChannelKind = HostChannelKind::None,
    vsock_port: u32 = 7790,
});

section!(
    Supervisor {
        restart_backoff_ms: Vec<u64> = vec![500, 1000, 2000, 5000, 15000, 60000],
        crash_loop_window_seconds: u64 = 300,
        crash_loop_max_restarts: u32 = 5,
        stop_grace_seconds: u64 = 10,
    }
);

section!(Limits {
    max_connections: u32 = 256,
    max_sessions: u32 = 64,
    max_concurrent_exec: u32 = 8,
    max_pending_approvals: u32 = 256,
    request_body_bytes: u64 = 1_048_576,
    change_body_bytes: u64 = 8_388_608,
});

section!(Approvals {
    call_ttl_seconds: u64 = andromeda_lisa::DEFAULT_CALL_TTL_SECONDS,
    change_ttl_seconds: u64 = 86_400,
});

section!(
    /// Layout overrides, the shape of `andromeda_core::PathsConfig` (T01 §4.16, T15 §5, T16 §5).
    PathsSection {
        home: Option<PathBuf> = None,
        runtime_dir: Option<PathBuf> = None,
        workspace: Option<PathBuf> = None,
        workspace_aliases: Vec<PathBuf> = Vec::new(),
        bin_dir: Option<PathBuf> = None,
        lib_dir: Option<PathBuf> = None,
        cache_dir: Option<PathBuf> = None,
    }
);

section!(
    /// T03 §5.
    Storage {
        group_commit_max_delay_ms: u64 = 10,
        group_commit_max_records: u32 = 64,
        writer_queue: u32 = 1024,
    }
);

section!(
    /// T03 §5.
    Sessions {
        checkpoint_every_records: u64 = 1000,
        cache_bytes: u64 = 16_777_216,
        idle_evict_seconds: u64 = 600,
        retain_closed_days: u32 = 7,
        retain_closed_max_bytes: u64 = 536_870_912,
        call_approval_ttl_seconds: u64 = 900,
        /// 0 turns the idle close of subagent sessions off (T03 §4.5).
        subagent_idle_close_seconds: u64 = 900,
    }
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnBrokenChain {
    Refuse,
    Quarantine,
}

section!(
    /// T03 §5. `on_broken_chain` defaults to refusing to start (dev README Q4).
    Audit {
        segment_max_bytes: u64 = 67_108_864,
        segment_max_age_hours: u32 = 24,
        head_every_records: u64 = 10_000,
        retain_days: u32 = 90,
        retain_max_bytes: u64 = 1_073_741_824,
        on_broken_chain: OnBrokenChain = OnBrokenChain::Refuse,
        query_scan_max_records: u64 = 50_000,
    }
);

section!(
    /// T03 §5.
    UsageConfig {
        raw_retain_days: u32 = 14,
        aggregate_retain_days: u32 = 400,
        egress_reserve_chunk_bytes: u64 = 1_048_576,
    }
);

/// A deployment file that passed the syntax, ownership and semantic checks.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub path: PathBuf,
    pub config: DeploymentConfig,
    pub paths: Paths,
}

/// Who must own the deployment file and its directory. Production uses root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedOwner(pub u32);

impl TrustedOwner {
    pub const ROOT: Self = Self(0);
}

fn invalid(path: &Path, message: impl std::fmt::Display) -> StartupFailure {
    StartupFailure::new(
        Step::Config,
        "config_invalid",
        format!("{} {message}", path.display()),
        "correct the deployment configuration and run `andromedad --check`",
    )
}

/// Read, check ownership of, parse and validate the deployment file.
///
/// The file is opened once and both its metadata and contents come from that
/// handle, so a swap between the check and the read cannot slip through.
///
/// # Errors
/// `config_unreadable` when it cannot be opened or read; `config_permissions`
/// when the file or its directory is not owned by `owner` or is writable by
/// group or others; `config_invalid` for syntax, unknown keys and semantic errors.
pub fn load(
    path: &Path,
    owner: TrustedOwner,
    layout: &InstallLayout,
) -> Result<LoadedConfig, StartupFailure> {
    let unreadable = |error: std::io::Error| {
        StartupFailure::new(
            Step::Config,
            "config_unreadable",
            format!("cannot read {}: {error}", path.display()),
            "check the file and ANDROMEDA_CONFIG",
        )
    };
    // Refuse a FIFO or device before opening it: opening one could block.
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(unreadable(std::io::Error::other("not a regular file")));
    }
    let file = File::open(path).map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err(unreadable(std::io::Error::other("not a regular file")));
    }
    check_trusted(path, &meta, owner, false)?;
    // Judge a symbolic link by its target: every directory above the real
    // file must keep anyone else from replacing it.
    let real = std::fs::canonicalize(path).map_err(unreadable)?;
    for dir in real.ancestors().skip(1) {
        let dir_meta = std::fs::metadata(dir).map_err(unreadable)?;
        check_trusted(dir, &dir_meta, owner, true)?;
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(invalid(
            path,
            format!("larger than {MAX_CONFIG_BYTES} bytes"),
        ));
    }
    let mut text = String::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(unreadable)?;
    let (config, paths) = parse(&text, layout).map_err(|e| invalid(path, e))?;
    Ok(LoadedConfig {
        path: path.to_owned(),
        config,
        paths,
    })
}

/// The file must belong to `owner`; a directory above it to `owner` or root.
/// Neither may be writable by group or others, except a sticky directory
/// (such as `/tmp`), where others cannot replace entries they do not own.
fn check_trusted(
    path: &Path,
    meta: &std::fs::Metadata,
    owner: TrustedOwner,
    directory: bool,
) -> Result<(), StartupFailure> {
    let mode = meta.mode() & 0o7777;
    let trusted_uid = meta.uid() == owner.0 || (directory && meta.uid() == 0);
    let sticky = directory && mode & 0o1000 != 0;
    if trusted_uid && (mode & 0o022 == 0 || sticky) {
        return Ok(());
    }
    let who = if owner == TrustedOwner::ROOT {
        "root".to_owned()
    } else {
        format!("uid {}", owner.0)
    };
    let chown = if meta.uid() == owner.0 {
        String::new()
    } else {
        format!("chown {} {} && ", owner.0, path.display())
    };
    let fix = if directory {
        format!("{chown}chmod go-w {}", path.display())
    } else {
        format!("{chown}chmod 0644 {}", path.display())
    };
    let what = if directory { "directory " } else { "" };
    Err(StartupFailure::new(
        Step::Config,
        "config_permissions",
        format!(
            "{what}{} must be owned by {who} and not writable by group or others (found {mode:04o} uid {} gid {})",
            path.display(),
            meta.uid(),
            meta.gid(),
        ),
        fix,
    ))
}

/// Parse and validate the text of a deployment file.
///
/// # Errors
/// A human-readable message, with the line number for syntax and unknown-key errors.
pub fn parse(text: &str, layout: &InstallLayout) -> Result<(DeploymentConfig, Paths), String> {
    let config: DeploymentConfig = toml::from_str(text).map_err(|e| {
        let start = e.span().map_or(0, |s| s.start.min(text.len()));
        let line = text[..start].matches('\n').count() + 1;
        format!(
            "line {line}: {}",
            describe(e.message().trim(), &text[..start])
        )
    })?;
    let paths = config.validate(layout)?;
    Ok((config, paths))
}

/// F07 §3.5 wording for unknown keys: `unknown field "foo" in [listen]`.
fn describe(message: &str, before: &str) -> String {
    let Some(field) = message
        .strip_prefix("unknown field `")
        .and_then(|rest| rest.split('`').next())
    else {
        return message.to_owned();
    };
    let table = before
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| l.starts_with('['))
        .and_then(|l| l.split(']').next())
        .map_or_else(
            || "at the top level".to_owned(),
            |h| format!("in {}]", h.trim_end()),
        );
    format!("unknown field \"{field}\" {table}")
}

fn account_name(field: &str, name: &str) -> Result<(), String> {
    // POSIX portable names as accepted by useradd and adduser.
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_');
    if first_ok
        && name.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        Ok(())
    } else {
        Err(format!(
            "accounts.{field}: \"{name}\" is not a valid account name"
        ))
    }
}

fn absolute(field: &str, path: &Path) -> Result<(), String> {
    let ok = path.is_absolute()
        && !path.as_os_str().as_encoded_bytes().contains(&0)
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{field}: \"{}\" must be an absolute path without \"..\"",
            path.display()
        ))
    }
}

fn loopback(field: &str, value: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = value
        .parse()
        .map_err(|_| format!("{field}: \"{value}\" is not an IP address with a port"))?;
    if !address.ip().to_canonical().is_loopback() || address.port() == 0 {
        return Err(format!(
            "{field}: \"{value}\" must be a loopback address with a fixed port"
        ));
    }
    Ok(address)
}

fn positive(field: &str, value: u64) -> Result<(), String> {
    if value == 0 {
        Err(format!("{field} must be greater than 0"))
    } else {
        Ok(())
    }
}

impl DeploymentConfig {
    /// Layout overrides for [`Paths::resolve`].
    #[must_use]
    pub fn paths_config(&self) -> PathsConfig {
        PathsConfig {
            home: self.paths.home.clone(),
            runtime_dir: self.paths.runtime_dir.clone(),
            workspace: self.paths.workspace.clone(),
            workspace_aliases: self.paths.workspace_aliases.clone(),
            bin_dir: self.paths.bin_dir.clone(),
            lib_dir: self.paths.lib_dir.clone(),
            cache_dir: self.paths.cache_dir.clone(),
        }
    }

    /// Control socket path.
    #[must_use]
    pub fn control_socket(&self, paths: &Paths) -> PathBuf {
        self.listen
            .control
            .clone()
            .unwrap_or_else(|| paths.control_socket())
    }

    /// Read-only viewer socket: off (`None`) unless `listen.viewer` names
    /// it (v0.2.0, coordinator 2026-12-06).
    #[must_use]
    pub fn viewer_socket(&self, _paths: &Paths) -> Option<PathBuf> {
        match self.listen.viewer.as_deref() {
            None | Some("") => None,
            Some(path) => Some(PathBuf::from(path)),
        }
    }

    /// The privileged helper's request socket.
    #[must_use]
    pub fn spawner_socket(&self, paths: &Paths) -> PathBuf {
        self.spawner
            .socket
            .clone()
            .unwrap_or_else(|| paths.spawner_socket())
    }

    /// The privileged helper's state directory (`[spawner] state_dir`, its
    /// apt journal): by default `<home>-sandbox`, beside the state volume,
    /// as the helper computes it (T06 §4.4.3).
    #[must_use]
    pub fn spawner_state_dir(&self, paths: &Paths) -> PathBuf {
        self.spawner.state_dir.clone().unwrap_or_else(|| {
            let home = paths.home();
            let name = home
                .file_name()
                .map_or_else(|| "andromeda".into(), |n| n.to_string_lossy().into_owned());
            home.with_file_name(format!("{name}-sandbox"))
        })
    }

    /// Model gateway listener.
    ///
    /// # Errors
    /// Never after [`DeploymentConfig::validate`] has succeeded.
    pub fn gateway_addr(&self) -> Result<SocketAddr, String> {
        loopback("listen.gateway", &self.listen.gateway)
    }

    /// `[gateway]` (T05 §4.6), checked: unknown keys, zero limits, a body
    /// larger than the body memory, inconsistent timeouts.
    ///
    /// # Errors
    /// The first violated rule, naming the key. Never after
    /// [`DeploymentConfig::validate`] has succeeded.
    pub fn gateway_settings(&self) -> Result<andromeda_gateway::GatewayConfig, String> {
        let settings: andromeda_gateway::GatewayConfig = toml::Value::Table(self.gateway.clone())
            .try_into()
            .map_err(|e: toml::de::Error| format!("[gateway]: {}", e.message().trim()))?;
        settings.validate().map_err(|e| format!("[gateway]: {e}"))?;
        Ok(settings)
    }

    /// The v0.1 TCP task listener, off unless explicitly configured.
    ///
    /// # Errors
    /// Never after [`DeploymentConfig::validate`] has succeeded.
    pub fn legacy_tasks_addr(&self) -> Result<Option<SocketAddr>, String> {
        if self.listen.legacy_tasks_tcp.is_empty() {
            Ok(None)
        } else {
            loopback("listen.legacy_tasks_tcp", &self.listen.legacy_tasks_tcp).map(Some)
        }
    }

    /// The settings this file changes that nothing reads in this version.
    /// They are parsed and checked like the others, so without this the
    /// operator who sets one is told nothing: the start warns of each and
    /// `--check` prints it. A key leaves the list with the work that reads
    /// it.
    #[must_use]
    pub fn unused_settings(&self) -> Vec<&'static str> {
        let (posture, channel) = (PostureConfig::default(), HostChannel::default());
        let (sessions, usage) = (Sessions::default(), UsageConfig::default());
        [
            (
                "listen.legacy_tasks_tcp",
                !self.listen.legacy_tasks_tcp.is_empty(),
            ),
            (
                "posture.memory_limit_bytes",
                self.posture.memory_limit_bytes != posture.memory_limit_bytes,
            ),
            (
                "host_channel.vsock_port",
                self.host_channel.vsock_port != channel.vsock_port,
            ),
            (
                "sessions.checkpoint_every_records",
                self.sessions.checkpoint_every_records != sessions.checkpoint_every_records,
            ),
            (
                "sessions.cache_bytes",
                self.sessions.cache_bytes != sessions.cache_bytes,
            ),
            (
                "usage.egress_reserve_chunk_bytes",
                self.usage.egress_reserve_chunk_bytes != usage.egress_reserve_chunk_bytes,
            ),
            // T06 §5's section: `executor.rs` still takes its defaults,
            // whatever is written here, and nothing checks the keys.
            ("executor", !self.executor.is_empty()),
        ]
        .into_iter()
        .filter_map(|(key, set)| set.then_some(key))
        .collect()
    }

    /// Semantic checks that serde cannot express.
    ///
    /// # Errors
    /// The first violated rule, naming the key.
    pub fn validate(&self, layout: &InstallLayout) -> Result<Paths, String> {
        if self.schema != 1 {
            return Err(format!(
                "schema {} is not supported (expected 1)",
                self.schema
            ));
        }
        self.validate_accounts()?;
        let paths = Paths::resolve(layout, &self.paths_config()).map_err(|e| e.to_string())?;

        self.validate_listeners(&paths)?;
        self.gateway_settings()?;
        self.validate_posture()?;
        self.validate_numbers()?;
        self.validate_retention()?;
        Ok(paths)
    }

    /// `UsageStore::compact` refuses these, and `maintain` would then fail
    /// every minute (T03 §4.5).
    fn validate_retention(&self) -> Result<(), String> {
        if self.usage.raw_retain_days < 2 {
            return Err("usage.raw_retain_days must be at least 2".into());
        }
        if self.usage.aggregate_retain_days < self.usage.raw_retain_days {
            return Err(
                "usage.aggregate_retain_days must not be less than usage.raw_retain_days".into(),
            );
        }
        Ok(())
    }

    fn validate_accounts(&self) -> Result<(), String> {
        let a = &self.accounts;
        for (field, name) in [
            ("kernel", &a.kernel),
            ("harness", &a.harness),
            ("tool", &a.tool),
            ("operators_group", &a.operators_group),
            ("workspace_group", &a.workspace_group),
        ] {
            account_name(field, name)?;
        }
        if a.kernel == a.harness || a.kernel == a.tool || a.harness == a.tool {
            return Err(
                "accounts: kernel, harness and tool must be three different accounts".into(),
            );
        }
        if a.operators_group == a.workspace_group {
            return Err(
                "accounts: operators_group and workspace_group must be different groups".into(),
            );
        }
        Ok(())
    }

    fn validate_listeners(&self, paths: &Paths) -> Result<(), String> {
        let control = self.control_socket(paths);
        absolute("listen.control", &control)?;
        let viewer = self.viewer_socket(paths);
        if let Some(viewer) = &viewer {
            absolute("listen.viewer", viewer)?;
        }
        let s = &self.spawner;
        let spawner = self.spawner_socket(paths);
        absolute("spawner.socket", &spawner)?;
        if viewer.as_ref() == Some(&control)
            || spawner == control
            || viewer.as_ref() == Some(&spawner)
        {
            return Err(
                "listen.control, listen.viewer and spawner.socket must be three different paths"
                    .into(),
            );
        }
        let gateway = self.gateway_addr()?;
        if let Some(legacy) = self.legacy_tasks_addr()?
            && legacy.port() == gateway.port()
            && legacy.ip().to_canonical() == gateway.ip().to_canonical()
        {
            return Err("listen.legacy_tasks_tcp must differ from listen.gateway".into());
        }
        if !matches!(s.egress_filter.as_str(), "auto" | "off") {
            return Err(format!(
                "spawner.egress_filter: expected \"auto\" or \"off\", found \"{}\"",
                s.egress_filter
            ));
        }
        if s.cgroup_base != "auto" {
            absolute("spawner.cgroup_base", Path::new(&s.cgroup_base))?;
        }

        Ok(())
    }

    fn validate_posture(&self) -> Result<(), String> {
        for mount in &self.posture.personal_mounts {
            absolute("posture.personal_mounts", mount)?;
        }
        if !matches!(self.posture.force_kind.as_str(), "" | "personal") {
            return Err(format!(
                "posture.force_kind: only \"\" or \"personal\" are allowed (posture can only be tightened), found \"{}\"",
                self.posture.force_kind
            ));
        }
        // The vsock host channel is T04-14 (v0.3) and token mode T04-15 (v0.4).
        // Token mode must never produce an operator (00 §2.1); until it is
        // implemented, neither kind can be configured.
        match self.host_channel.kind {
            HostChannelKind::None => {}
            HostChannelKind::Vsock | HostChannelKind::Token => {
                return Err("host_channel.kind: only \"none\" is supported by this release".into());
            }
        }

        Ok(())
    }

    /// F04 §3.5: the ranges the approval broker accepts. The call TTL's
    /// check is `andromeda_lisa::check_call_ttl_seconds`, the one
    /// `andromeda state import` reads the same configuration with (#424
    /// review).
    fn validate_approval_ttls(&self) -> Result<(), String> {
        andromeda_lisa::check_call_ttl_seconds(self.approvals.call_ttl_seconds)?;
        let (value, range) = (
            self.approvals.change_ttl_seconds,
            crate::approvals::CHANGE_TTL_SECONDS,
        );
        if !range.contains(&value) {
            return Err(format!(
                "approvals.change_ttl_seconds must be within {}–{}, not {value}",
                range.start(),
                range.end()
            ));
        }
        Ok(())
    }

    fn validate_numbers(&self) -> Result<(), String> {
        self.validate_approval_ttls()?;
        let sup = &self.supervisor;
        if sup.restart_backoff_ms.is_empty() || sup.restart_backoff_ms.contains(&0) {
            return Err(
                "supervisor.restart_backoff_ms must be a non-empty list of positive delays".into(),
            );
        }
        if sup.restart_backoff_ms.windows(2).any(|w| w[0] > w[1]) {
            return Err("supervisor.restart_backoff_ms must not decrease".into());
        }
        positive(
            "supervisor.crash_loop_window_seconds",
            sup.crash_loop_window_seconds,
        )?;
        positive(
            "supervisor.crash_loop_max_restarts",
            u64::from(sup.crash_loop_max_restarts),
        )?;

        let l = &self.limits;
        for (field, value) in [
            ("limits.max_connections", u64::from(l.max_connections)),
            ("limits.max_sessions", u64::from(l.max_sessions)),
            (
                "limits.max_concurrent_exec",
                u64::from(l.max_concurrent_exec),
            ),
            (
                "limits.max_pending_approvals",
                u64::from(l.max_pending_approvals),
            ),
            ("limits.request_body_bytes", l.request_body_bytes),
            ("limits.change_body_bytes", l.change_body_bytes),
            (
                "approvals.call_ttl_seconds",
                self.approvals.call_ttl_seconds,
            ),
            (
                "approvals.change_ttl_seconds",
                self.approvals.change_ttl_seconds,
            ),
            (
                "storage.group_commit_max_records",
                u64::from(self.storage.group_commit_max_records),
            ),
            ("storage.writer_queue", u64::from(self.storage.writer_queue)),
            (
                "sessions.checkpoint_every_records",
                self.sessions.checkpoint_every_records,
            ),
            ("audit.segment_max_bytes", self.audit.segment_max_bytes),
            ("audit.head_every_records", self.audit.head_every_records),
            (
                "audit.query_scan_max_records",
                self.audit.query_scan_max_records,
            ),
            (
                "audit.segment_max_age_hours",
                u64::from(self.audit.segment_max_age_hours),
            ),
            ("audit.retain_days", u64::from(self.audit.retain_days)),
            ("audit.retain_max_bytes", self.audit.retain_max_bytes),
            ("supervisor.stop_grace_seconds", sup.stop_grace_seconds),
            ("sessions.cache_bytes", self.sessions.cache_bytes),
            (
                "sessions.idle_evict_seconds",
                self.sessions.idle_evict_seconds,
            ),
            (
                "sessions.retain_closed_days",
                u64::from(self.sessions.retain_closed_days),
            ),
            (
                "sessions.retain_closed_max_bytes",
                self.sessions.retain_closed_max_bytes,
            ),
            (
                "sessions.call_approval_ttl_seconds",
                self.sessions.call_approval_ttl_seconds,
            ),
            (
                "usage.raw_retain_days",
                u64::from(self.usage.raw_retain_days),
            ),
            (
                "usage.aggregate_retain_days",
                u64::from(self.usage.aggregate_retain_days),
            ),
            (
                "usage.egress_reserve_chunk_bytes",
                self.usage.egress_reserve_chunk_bytes,
            ),
        ] {
            positive(field, value)?;
        }
        Ok(())
    }
}
