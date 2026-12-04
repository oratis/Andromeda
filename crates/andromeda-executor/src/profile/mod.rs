//! Sandbox profiles (T06 §4.2): Ring 0 data that says what a sandboxed
//! process may read, write and reach. Requests only name a profile; the
//! helper and `andromedad` read the same root-owned files and never accept
//! profile content from a request.

pub mod builtin;
mod schema;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use andromeda_core::action::is_reserved_env_name;
use andromeda_core::{NetworkNeed, Paths, normalized_absolute};
use thiserror::Error;

pub use builtin::{DenySet, KERNEL_DAEMON, ProtectedRoot, deny_set, write_deny};

use crate::proto::{Account, ErrorCode, ProfileName, ShapeError, SpawnKind, SpawnRequest};

/// The only profile schema version.
pub const PROFILE_SCHEMA: u32 = 1;
/// The default profile (T02 `[exec].default_profile`).
pub const DEFAULT_PROFILE: &str = "workspace";

/// Values for the path variables a profile may use.
#[derive(Debug, Clone)]
pub struct PathContext {
    pub paths: Paths,
    /// UID of the `tool` account, for `${tool_runtime_dir}`.
    pub tool_uid: u32,
}

impl PathContext {
    fn workspaces(&self) -> Vec<PathBuf> {
        let mut all = vec![self.paths.workspace()];
        all.extend(self.paths.workspace_aliases());
        all
    }

    fn variable(&self, name: &str) -> Option<Vec<PathBuf>> {
        Some(match name {
            "workspace" => self.workspaces(),
            "agent_home" => self.workspaces().iter().map(|w| w.join(".home")).collect(),
            "andromeda_home" => vec![self.paths.home().to_owned()],
            "lisa_home" => vec![self.paths.lisa_home()],
            "tool_runtime_dir" => vec![self.paths.agent_runtime_dir(self.tool_uid)?],
            _ => return None,
        })
    }
}

/// The system-call policy a profile selects. v0.2 has only `standard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallPolicy {
    Standard,
}

impl SyscallPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
        }
    }
}

/// Landlock scopes (ABI 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LandlockScope {
    Signal,
    AbstractUnixSocket,
}

impl LandlockScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signal => "signal",
            Self::AbstractUnixSocket => "abstract_unix_socket",
        }
    }
}

/// How memory is limited when no cgroup is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryFallback {
    None,
    RlimitAs,
}

/// A validated profile with every path variable expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: ProfileName,
    pub description: String,
    pub accounts: BTreeSet<Account>,
    pub kinds: BTreeSet<SpawnKind>,
    pub read: Vec<PathBuf>,
    pub write: Vec<PathBuf>,
    pub extra_write_under: Vec<PathBuf>,
    pub devices: Vec<PathBuf>,
    pub deny_sets: BTreeSet<DenySet>,
    /// The expanded deny sets: removed from every grant.
    pub deny: Vec<ProtectedRoot>,
    /// The implicit write-deny set.
    pub write_deny: Vec<ProtectedRoot>,
    pub hide_personal_mounts: bool,
    pub network_default: NetworkNeed,
    pub network_max: NetworkNeed,
    pub landlock_net: bool,
    pub syscalls: SyscallPolicy,
    pub landlock_scopes: BTreeSet<LandlockScope>,
    pub oom_score_adj: i32,
    pub nofile: u64,
    pub memory_fallback: MemoryFallback,
    pub env_set: BTreeMap<String, String>,
}

/// A profile that failed to load. `rule` is `P1`–`P6` or `schema`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub struct ProfileError {
    pub rule: &'static str,
    pub message: String,
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.rule, self.message)
    }
}

fn fail(rule: &'static str, message: impl Into<String>) -> ProfileError {
    ProfileError {
        rule,
        message: message.into(),
    }
}

/// Whether one path equals, contains or lies inside the other.
#[must_use]
pub fn related(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn normalized(path: PathBuf) -> Result<PathBuf, ProfileError> {
    let ok = path.to_str().is_some_and(|p| !p.contains('\0'))
        && normalized_absolute(&path).as_ref().map(|p| p.as_os_str()) == Some(path.as_os_str());
    if ok {
        Ok(path)
    } else {
        Err(fail(
            "P2",
            format!("{} is not a normalized absolute path", path.display()),
        ))
    }
}

fn expand(raw: &str, ctx: &PathContext) -> Result<Vec<PathBuf>, ProfileError> {
    // §4.2: a variable may only start a path; anywhere else `${` would be
    // taken literally and grant a path nobody meant.
    if raw.match_indices("${").any(|(at, _)| at != 0) {
        return Err(fail(
            "P2",
            format!("a variable may only start a path: {raw:?}"),
        ));
    }
    let Some(rest) = raw.strip_prefix("${") else {
        return Ok(vec![normalized(PathBuf::from(raw))?]);
    };
    let (name, tail) = rest
        .split_once('}')
        .ok_or_else(|| fail("P2", format!("unterminated variable in {raw:?}")))?;
    if !(tail.is_empty() || tail.starts_with('/')) {
        return Err(fail(
            "P2",
            format!("text after a variable must start with '/': {raw:?}"),
        ));
    }
    let bases = ctx
        .variable(name)
        .ok_or_else(|| fail("P2", format!("unknown or unavailable variable ${{{name}}}")))?;
    bases
        .into_iter()
        .map(|base| {
            let mut joined = base.into_os_string();
            joined.push(tail);
            normalized(PathBuf::from(joined))
        })
        .collect()
}

fn expand_all(raw: &[String], ctx: &PathContext) -> Result<Vec<PathBuf>, ProfileError> {
    let mut out = Vec::new();
    for item in raw {
        for path in expand(item, ctx)? {
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    Ok(out)
}

fn network(value: &str) -> Result<NetworkNeed, ProfileError> {
    Ok(match value {
        "none" => NetworkNeed::None,
        "gateway_only" => NetworkNeed::GatewayOnly,
        "allowlist" => NetworkNeed::Allowlist,
        "full" => NetworkNeed::Full,
        other => return Err(fail("schema", format!("unknown network need {other:?}"))),
    })
}

/// The wire spelling of a network need.
#[must_use]
pub const fn network_name(need: NetworkNeed) -> &'static str {
    match need {
        NetworkNeed::None => "none",
        NetworkNeed::GatewayOnly => "gateway_only",
        NetworkNeed::Allowlist => "allowlist",
        NetworkNeed::Full => "full",
    }
}

/// `need` is at most as wide as `max` (`none < gateway_only < allowlist < full`).
#[must_use]
pub fn within(need: NetworkNeed, max: NetworkNeed) -> bool {
    need.narrower(max) == need
}

fn set_of<T: Ord>(
    items: &[String],
    what: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<BTreeSet<T>, ProfileError> {
    let mut out = BTreeSet::new();
    for item in items {
        if !out
            .insert(parse(item).ok_or_else(|| fail("schema", format!("unknown {what} {item:?}")))?)
        {
            return Err(fail("schema", format!("duplicate {what} {item:?}")));
        }
    }
    Ok(out)
}

impl Profile {
    /// Parse and validate profile text (rules P2–P6). `file_stem` is the
    /// file name without `.toml`; it must equal `name` (part of P1).
    ///
    /// # Errors
    /// Returns the first violated rule.
    pub fn parse(text: &str, file_stem: &str, ctx: &PathContext) -> Result<Self, ProfileError> {
        let raw: schema::RawProfile =
            toml::from_str(text).map_err(|err| fail("P1", err.to_string()))?;
        if raw.schema != PROFILE_SCHEMA {
            return Err(fail("schema", format!("unsupported schema {}", raw.schema)));
        }
        let name =
            ProfileName::new(raw.name.clone()).map_err(|err| fail("schema", err.to_string()))?;
        if raw.name != file_stem {
            return Err(fail(
                "P1",
                format!("name {:?} does not match the file name", raw.name),
            ));
        }
        if raw.name == KERNEL_DAEMON {
            return Err(fail("P1", "kernel-daemon is reserved for andromeda-init"));
        }
        let accounts = set_of(&raw.accounts, "account", |a| match a {
            "tool" => Some(Account::Tool),
            "harness" => Some(Account::Harness),
            _ => None,
        })?;
        let kinds = set_of(&raw.kinds, "kind", |k| match k {
            "exec" => Some(SpawnKind::Exec),
            "service" => Some(SpawnKind::Service),
            _ => None,
        })?;
        if accounts.is_empty() || kinds.is_empty() {
            return Err(fail("schema", "accounts and kinds must not be empty"));
        }

        let fs = &raw.filesystem;
        let read = expand_all(&fs.read, ctx)?;
        let write = expand_all(&fs.write, ctx)?;
        let extra_write_under = expand_all(&fs.extra_write_under, ctx)?;
        let devices = expand_all(&fs.devices, ctx)?;
        for device in &devices {
            check_device(device)?;
        }
        let deny_sets = set_of(&fs.deny, "deny set", DenySet::parse)?;

        let (deny, write_deny) = check_denials(
            &accounts,
            fs.hide_personal_mounts,
            &deny_sets,
            &write,
            &extra_write_under,
            ctx,
        )?;

        // P5: the default never exceeds the maximum.
        let network_default = network(&raw.network.default)?;
        let network_max = network(&raw.network.max)?;
        if !within(network_default, network_max) {
            return Err(fail("P5", "network.default is wider than network.max"));
        }

        // P6: built-in syscall policy and valid scopes.
        let syscalls = match raw.syscalls.policy.as_str() {
            "standard" => SyscallPolicy::Standard,
            other => return Err(fail("P6", format!("unknown syscall policy {other:?}"))),
        };
        let landlock_scopes = set_of(
            &raw.syscalls.landlock_scopes,
            "landlock scope",
            |s| match s {
                "signal" => Some(LandlockScope::Signal),
                "abstract_unix_socket" => Some(LandlockScope::AbstractUnixSocket),
                _ => None,
            },
        )
        .map_err(|err| fail("P6", err.message))?;

        let memory_fallback = check_process(&raw.process, &raw.env)?;
        let process = &raw.process;

        Ok(Self {
            name,
            description: raw.description,
            accounts,
            kinds,
            read,
            write,
            extra_write_under,
            devices,
            deny_sets,
            deny,
            write_deny,
            hide_personal_mounts: fs.hide_personal_mounts,
            network_default,
            network_max,
            landlock_net: raw.network.landlock_net,
            syscalls,
            landlock_scopes,
            oom_score_adj: process.oom_score_adj,
            nofile: process.nofile,
            memory_fallback,
            env_set: raw.env.set,
        })
    }

    /// Check the profile-dependent request rules: H5 (account and kind),
    /// the containment part of H8, and H9.
    ///
    /// # Errors
    /// Returns the first violated rule with its wire code.
    pub fn check_request(&self, request: &SpawnRequest) -> Result<(), ShapeError> {
        if !self.accounts.contains(&request.account) || !self.kinds.contains(&request.kind) {
            return Err(ShapeError {
                rule: "H5",
                code: ErrorCode::ProfileMismatch,
                message: format!(
                    "profile {} does not allow {} {}",
                    self.name, request.account, request.kind
                ),
            });
        }
        for root in &request.write_roots {
            // Prefix tests are only meaningful on normalized paths; do not
            // rely on the caller having run `validate_shape`.
            crate::proto::validate::check_path("write_roots", root)?;
            let contained = self
                .extra_write_under
                .iter()
                .any(|base| root.starts_with(base));
            let protected = self
                .write_deny
                .iter()
                .chain(&self.deny)
                .any(|r| related(root, &r.path));
            if !contained || protected {
                return Err(ShapeError {
                    rule: "H8",
                    code: ErrorCode::InvalidRequest,
                    message: format!(
                        "write root {} is not permitted by profile {}",
                        root.display(),
                        self.name
                    ),
                });
            }
        }
        if !within(request.network, self.network_max) {
            return Err(ShapeError {
                rule: "H9",
                code: ErrorCode::LimitExceeded,
                message: format!(
                    "network {} exceeds profile maximum {}",
                    network_name(request.network),
                    network_name(self.network_max)
                ),
            });
        }
        Ok(())
    }
}

/// Device nodes no profile may list, whatever the file system says.
pub const FORBIDDEN_DEVICES: &[&str] = &["/dev/mem", "/dev/kmem", "/dev/port"];

/// A device entry lies strictly below `/dev` (`/dev` itself would open
/// every node), is not a memory or port device, and is not a block device.
fn check_device(device: &Path) -> Result<(), ProfileError> {
    let shown = device.display();
    if !device.starts_with("/dev") || device == Path::new("/dev") {
        return Err(fail("P2", format!("device {shown} is not below /dev")));
    }
    if FORBIDDEN_DEVICES.iter().any(|d| device == Path::new(d)) {
        return Err(fail("P2", format!("device {shown} is never granted")));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if std::fs::metadata(device).is_ok_and(|m| m.file_type().is_block_device()) {
            return Err(fail("P2", format!("block device {shown} is never granted")));
        }
    }
    Ok(())
}

fn check_denials(
    accounts: &BTreeSet<Account>,
    hide_personal_mounts: bool,
    deny_sets: &BTreeSet<DenySet>,
    write: &[PathBuf],
    extra_write_under: &[PathBuf],
    ctx: &PathContext,
) -> Result<(Vec<ProtectedRoot>, Vec<ProtectedRoot>), ProfileError> {
    // P3: tool profiles hide kernel state and LISA_HOME; harness
    // profiles hide kernel state.
    if accounts.contains(&Account::Tool)
        && !(deny_sets.contains(&DenySet::KernelPrivate)
            && deny_sets.contains(&DenySet::ToolPrivate))
    {
        return Err(fail(
            "P3",
            "tool profiles must deny @kernel_private and @tool_private",
        ));
    }
    if accounts.contains(&Account::Harness) && !deny_sets.contains(&DenySet::KernelPrivate) {
        return Err(fail("P3", "harness profiles must deny @kernel_private"));
    }
    if accounts.contains(&Account::Tool) && !hide_personal_mounts {
        return Err(fail(
            "P3",
            "tool profiles must set hide_personal_mounts = true",
        ));
    }

    // P4: no writable root may touch the write-deny set.
    let write_deny = write_deny(&ctx.paths);
    let deny: Vec<ProtectedRoot> = deny_sets
        .iter()
        .flat_map(|set| deny_set(*set, &ctx.paths))
        .collect();
    for path in write.iter().chain(extra_write_under) {
        if let Some(hit) = write_deny
            .iter()
            .chain(&deny)
            .find(|r| related(path, &r.path))
        {
            return Err(fail(
                "P4",
                format!(
                    "{} overlaps protected root {} ({})",
                    path.display(),
                    hit.path.display(),
                    hit.rule
                ),
            ));
        }
    }

    Ok((deny, write_deny))
}

fn check_process(
    process: &schema::RawProcess,
    env: &schema::RawEnv,
) -> Result<MemoryFallback, ProfileError> {
    if !(0..=1000).contains(&process.oom_score_adj) {
        return Err(fail(
            "schema",
            "process.oom_score_adj must be within 0..=1000",
        ));
    }
    if process.nofile == 0 || process.nofile > crate::launcher::spec::MAX_NOFILE {
        return Err(fail("schema", "process.nofile must be within 1..=1048576"));
    }
    let memory_fallback = match process.memory_fallback.as_str() {
        "none" => MemoryFallback::None,
        "rlimit_as" => MemoryFallback::RlimitAs,
        other => return Err(fail("schema", format!("unknown memory_fallback {other:?}"))),
    };
    // The same rules as H7 for requests, plus the reserved names.
    for (name, value) in &env.set {
        if !crate::proto::validate::valid_env_name(name) || is_reserved_env_name(name) {
            return Err(fail("schema", format!("env.set may not contain {name:?}")));
        }
        if value.contains('\0') {
            return Err(fail(
                "schema",
                format!("env.set value of {name} contains NUL"),
            ));
        }
    }

    Ok(memory_fallback)
}

/// Every profile found in a directory, keyed by name. A profile that fails
/// validation stays in the set as an error so that requests naming it can
/// report why it is unavailable.
#[derive(Debug, Clone, Default)]
pub struct ProfileSet {
    profiles: BTreeMap<String, Result<Arc<Profile>, ProfileError>>,
}

impl ProfileSet {
    /// Load `<dir>/*.toml`. The directory and each file must be owned by
    /// `owner_uid` (root in production) without group or other write
    /// permission, and each file must be a regular file (P1). Write grants
    /// are checked against the protected roots again after resolving
    /// symlinks on disk (P4).
    ///
    /// # Errors
    /// The directory cannot be read, or its owner or mode is wrong.
    pub fn load_dir(dir: &Path, ctx: &PathContext, owner_uid: u32) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(dir)?;
            if !meta.is_dir() || meta.uid() != owner_uid || meta.mode() & 0o022 != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "{} must be a directory owned by UID {owner_uid} and not group- or world-writable",
                        dir.display()
                    ),
                ));
            }
        }
        let mut profiles = BTreeMap::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(stem) = path
                .extension()
                .filter(|e| *e == "toml")
                .and(path.file_stem())
                .and_then(|s| s.to_str())
            else {
                continue;
            };
            profiles.insert(
                stem.to_owned(),
                load_file(&path, stem, ctx, owner_uid).map(Arc::new),
            );
        }
        Ok(Self { profiles })
    }

    /// Build a set from in-memory texts (factory profiles in tests and in
    /// `andromeda-sandbox` diagnostics). Ownership is not checked.
    #[must_use]
    pub fn from_texts(texts: &[(&str, &str)], ctx: &PathContext) -> Self {
        let profiles = texts
            .iter()
            .map(|(stem, text)| {
                (
                    (*stem).to_owned(),
                    Profile::parse(text, stem, ctx).map(Arc::new),
                )
            })
            .collect();
        Self { profiles }
    }

    /// H5: the named profile, if it exists and validated.
    ///
    /// # Errors
    /// `profile_unknown` for `kernel-daemon`, a missing profile or one that
    /// failed validation.
    pub fn get(&self, name: &ProfileName) -> Result<Arc<Profile>, ShapeError> {
        let unknown = |message: String| ShapeError {
            rule: "H5",
            code: ErrorCode::ProfileUnknown,
            message,
        };
        if name.as_str() == KERNEL_DAEMON {
            return Err(unknown(
                "kernel-daemon cannot be spawned by the helper".into(),
            ));
        }
        match self.profiles.get(name.as_str()) {
            Some(Ok(profile)) => Ok(Arc::clone(profile)),
            Some(Err(err)) => Err(unknown(format!("profile {name} is unavailable: {err}"))),
            None => Err(unknown(format!("no profile named {name}"))),
        }
    }

    /// Names of profiles that failed validation, with the reason.
    pub fn failures(&self) -> impl Iterator<Item = (&str, &ProfileError)> {
        self.profiles
            .iter()
            .filter_map(|(name, result)| result.as_ref().err().map(|err| (name.as_str(), err)))
    }

    /// Names of usable profiles.
    pub fn available(&self) -> impl Iterator<Item = &str> {
        self.profiles
            .iter()
            .filter(|(_, result)| result.is_ok())
            .map(|(name, _)| name.as_str())
    }
}

fn load_file(
    path: &Path,
    stem: &str,
    ctx: &PathContext,
    owner_uid: u32,
) -> Result<Profile, ProfileError> {
    use std::io::Read;
    let p1 = |err: std::io::Error| fail("P1", err.to_string());
    let linked = std::fs::symlink_metadata(path).map_err(p1)?;
    let file = std::fs::File::open(path).map_err(p1)?;
    // Check what was opened, not the path again: the file it names could be
    // swapped between the two.
    let meta = file.metadata().map_err(p1)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let same = linked.is_file() && (linked.dev(), linked.ino()) == (meta.dev(), meta.ino());
        if !same || !meta.is_file() || meta.uid() != owner_uid || meta.mode() & 0o022 != 0 {
            return Err(fail(
                "P1",
                format!(
                    "{} must be a regular file owned by UID {owner_uid} and not group- or world-writable",
                    path.display()
                ),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (linked, owner_uid);
    let mut text = String::new();
    file.take(MAX_PROFILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(p1)?;
    if text.len() as u64 > MAX_PROFILE_BYTES {
        return Err(fail("P1", format!("{} exceeds 64 KiB", path.display())));
    }
    let profile = Profile::parse(&text, stem, ctx)?;
    profile.check_resolved_writes()?;
    Ok(profile)
}

/// Largest profile file.
pub const MAX_PROFILE_BYTES: u64 = 64 * 1024;

/// A path and, when it exists, where its symlinks lead.
fn with_real(path: &Path) -> Vec<PathBuf> {
    let mut forms = vec![path.to_owned()];
    if let Ok(real) = std::fs::canonicalize(path)
        && real != path
    {
        forms.push(real);
    }
    forms
}

impl Profile {
    /// P4 on disk: a write grant spelled through a symlink (for example a
    /// runtime directory under `/var/run`, where `/var/run` leads to
    /// `/run`) must not reach a protected root either.
    fn check_resolved_writes(&self) -> Result<(), ProfileError> {
        let protected: Vec<(PathBuf, &'static str)> = self
            .write_deny
            .iter()
            .chain(&self.deny)
            .flat_map(|r| with_real(&r.path).into_iter().map(move |p| (p, r.rule)))
            .collect();
        for grant in self.write.iter().chain(&self.extra_write_under) {
            for form in with_real(grant) {
                if let Some((hit, rule)) = protected.iter().find(|(p, _)| related(&form, p)) {
                    return Err(fail(
                        "P4",
                        format!(
                            "{} resolves to {}, which overlaps protected root {} ({rule})",
                            grant.display(),
                            form.display(),
                            hit.display()
                        ),
                    ));
                }
            }
        }
        Ok(())
    }
}
