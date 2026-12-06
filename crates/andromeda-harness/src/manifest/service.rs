//! Service manifests (T04 §4.6): `harness/services/<name>.toml` in a
//! generation (Ring 2), and the built-in `lisa` service.
//!
//! A manifest is what a conversation can propose, so it can never name the
//! harness account (only the built-in `lisa` service runs as `harness`),
//! never set a reserved environment variable, and never start a program by
//! a relative name.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Component, Path, PathBuf};

use andromeda_core::ItemName;
use serde::Deserialize;

use super::{ManifestError, parse, schema_one};

/// Whose service it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAccount {
    Harness,
    Tool,
}

/// When an exited service is started again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    Always,
    #[default]
    OnFailure,
    Never,
}

/// How readiness is checked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadyKind {
    /// Ready once the program started.
    #[default]
    None,
    /// `target` = `http://host:port/path` answers 2xx or 3xx.
    Http,
    /// `target` = `host:port` accepts a TCP connection.
    Tcp,
    /// `target` = an absolute path exists.
    File,
    /// Ready `target` seconds after the start.
    Delay,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadySpec {
    #[serde(default)]
    pub kind: ReadyKind,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default = "ready_timeout")]
    pub timeout_seconds: u32,
}

const fn ready_timeout() -> u32 {
    30
}

impl Default for ReadySpec {
    fn default() -> Self {
        Self {
            kind: ReadyKind::None,
            target: None,
            timeout_seconds: ready_timeout(),
        }
    }
}

/// The signal that asks a service to stop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum StopSignal {
    #[default]
    Term,
    Int,
    Hup,
    Quit,
    Usr1,
    Usr2,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopSpec {
    #[serde(default)]
    pub signal: StopSignal,
    #[serde(default = "stop_grace")]
    pub grace_seconds: u32,
}

const fn stop_grace() -> u32 {
    10
}

impl Default for StopSpec {
    fn default() -> Self {
        Self {
            signal: StopSignal::Term,
            grace_seconds: stop_grace(),
        }
    }
}

/// Where a manifest comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceSource {
    /// Shipped with the image (the `lisa` service, T11).
    Builtin,
    /// `harness/services/<name>.toml` of the current generation.
    Generation,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawService {
    schema: u32,
    name: ItemName,
    account: ServiceAccount,
    argv: Vec<String>,
    cwd: PathBuf,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    profiles: Vec<String>,
    #[serde(default)]
    after: Vec<ItemName>,
    #[serde(default)]
    restart: RestartPolicy,
    #[serde(default)]
    critical: bool,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    ready: ReadySpec,
    #[serde(default)]
    stop: StopSpec,
}

/// A validated service manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceManifest {
    pub source: ServiceSource,
    pub name: ItemName,
    pub account: ServiceAccount,
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    /// The sandbox profile (T06). `None` only for the built-in harness
    /// service, which uses `service-lisa`.
    pub profile: Option<String>,
    /// Deployment profiles it runs under; empty means all of them.
    pub profiles: Vec<String>,
    pub after: Vec<ItemName>,
    pub restart: RestartPolicy,
    pub critical: bool,
    pub env: BTreeMap<String, String>,
    pub ready: ReadySpec,
    pub stop: StopSpec,
}

/// Longest readiness timeout, delay and stop grace, in seconds.
pub const MAX_SERVICE_SECONDS: u32 = 600;

/// A sandbox profile name: `^[a-z][a-z0-9-]{0,31}$` (T06).
fn profile_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// An absolute path in lexically normal form (no `.`, `..`, doubled or
/// trailing separators), without NUL.
fn normal_absolute(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    path.is_absolute()
        && !text.contains('\0')
        && (text == "/" || !text.ends_with('/'))
        && !text.contains("//")
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// Variable names the executor and the supervisor set themselves (T06
/// §4.10, T01 §4.4): `ANDROMEDA_*` and `*_PROXY` in any case, `LISA_*`,
/// `LD_*`, `PATH` and `HOME` exactly.
fn reserved_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("ANDROMEDA_")
        || upper.ends_with("_PROXY")
        || name.starts_with("LISA_")
        || name.starts_with("LD_")
        || name == "PATH"
        || name == "HOME"
}

fn env_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// A loopback IP literal with a port: `127.x.x.x:port` or `[::1]:port`.
/// The probe runs as the kernel account, which the packet filter does not
/// restrict, so a host name (resolved by the kernel: a DNS channel) or a
/// remote address is never probed.
fn loopback_port(text: &str) -> bool {
    text.parse::<std::net::SocketAddr>()
        .is_ok_and(|a| a.ip().is_loopback() && a.port() > 0)
}

/// An HTTP probe path: `/` then visible ASCII only (no space or control
/// character that could end the request line and smuggle another).
fn probe_path(path: &str) -> bool {
    path.starts_with('/') && path.len() <= 256 && path.bytes().all(|b| b.is_ascii_graphic())
}

/// Names that are not services: the built-in `lisa` and the names of the
/// daemon's own logs (F06), which a service log must never replace.
pub const RESERVED_SERVICE_NAMES: &[&str] = &[
    "lisa",
    "andromedad",
    "andromeda",
    "rescue",
    "init",
    "startup",
];

fn check_ready(file: &str, ready: &ReadySpec) -> Result<(), ManifestError> {
    let bad = |message: &str| Err(ManifestError::new(file, format!("[ready] {message}")));
    if !(1..=MAX_SERVICE_SECONDS).contains(&ready.timeout_seconds) {
        return bad("timeout_seconds must be 1..=600");
    }
    let target = ready.target.as_deref();
    match (ready.kind, target) {
        (ReadyKind::None, None) => Ok(()),
        (ReadyKind::None, Some(_)) => bad("kind = \"none\" takes no target"),
        (_, None) => bad("this kind needs a target"),
        (ReadyKind::Tcp, Some(t)) if loopback_port(t) => Ok(()),
        (ReadyKind::Tcp, Some(_)) => {
            bad("a tcp target is a loopback address and port (127.0.0.1:5900, [::1]:5900)")
        }
        (ReadyKind::Http, Some(t))
            if t.strip_prefix("http://").is_some_and(|rest| {
                let (authority, path) = rest.find('/').map_or((rest, "/"), |i| rest.split_at(i));
                loopback_port(authority) && probe_path(path)
            }) =>
        {
            Ok(())
        }
        (ReadyKind::Http, Some(_)) => bad(
            "an http target is http://<loopback address>:port/path, the path visible ASCII only",
        ),
        (ReadyKind::File, Some(t)) if normal_absolute(Path::new(t)) => Ok(()),
        (ReadyKind::File, Some(_)) => bad("a file target is an absolute, normalized path"),
        (ReadyKind::Delay, Some(t))
            if t.parse::<u32>()
                .is_ok_and(|s| (1..=MAX_SERVICE_SECONDS).contains(&s)) =>
        {
            Ok(())
        }
        (ReadyKind::Delay, Some(_)) => bad("a delay target is a number of seconds, 1..=600"),
    }
}

impl ServiceManifest {
    /// Parse and validate one manifest. A generation manifest must be named
    /// after its file (`services/<name>.toml`) and may not run as the
    /// harness account.
    ///
    /// # Errors
    /// Syntax, unknown keys, or a rule above (`manifest_invalid`); a name
    /// that is not the file's (`reference_invalid`).
    pub fn parse(file: &str, text: &str, source: ServiceSource) -> Result<Self, ManifestError> {
        let raw: RawService = parse(file, text)?;
        schema_one(file, raw.schema)?;
        let bad = |message: String| Err(ManifestError::new(file, message));
        if source == ServiceSource::Generation {
            if RESERVED_SERVICE_NAMES.contains(&raw.name.as_str()) {
                return bad(format!("the name {} is reserved", raw.name));
            }
            let stem = Path::new(file).file_stem().and_then(|s| s.to_str());
            if stem != Some(raw.name.as_str()) {
                return Err(ManifestError::reference(
                    file,
                    format!(
                        "the service is named {:?} but its file is not",
                        raw.name.as_str()
                    ),
                ));
            }
            if raw.account == ServiceAccount::Harness {
                return bad(
                    "account = \"harness\" is reserved for the built-in lisa service".into(),
                );
            }
        }
        let Some(program) = raw.argv.first() else {
            return bad("argv must not be empty".into());
        };
        if !normal_absolute(Path::new(program)) {
            return bad("argv[0] must be an absolute, normalized path".into());
        }
        if raw.argv.len() > 256 || raw.argv.iter().any(|a| a.contains('\0') || a.len() > 4096) {
            return bad("argv: at most 256 arguments of 4096 bytes, without NUL".into());
        }
        if !normal_absolute(&raw.cwd) {
            return bad("cwd must be an absolute, normalized path".into());
        }
        match (&raw.profile, raw.account) {
            (Some(p), _) if !profile_name(p) => {
                return bad(format!("profile {p:?} is not a profile name"));
            }
            (None, ServiceAccount::Tool) => {
                return bad("account = \"tool\" needs a profile".into());
            }
            _ => {}
        }
        if raw.profiles.iter().any(|p| !profile_name(p)) {
            return bad("profiles: each entry is a deployment profile name".into());
        }
        if raw.after.contains(&raw.name) {
            return bad("a service cannot come after itself".into());
        }
        for (name, value) in &raw.env {
            if !env_name(name) || value.contains('\0') || value.len() > 4096 {
                return bad(format!("env: {name:?} is not a valid variable"));
            }
            if reserved_env(name) {
                return bad(format!(
                    "env: {name} is set by andromedad, not by a manifest"
                ));
            }
        }
        check_ready(file, &raw.ready)?;
        if !(1..=MAX_SERVICE_SECONDS).contains(&raw.stop.grace_seconds) {
            return bad("[stop] grace_seconds must be 1..=600".into());
        }
        Ok(Self {
            source,
            name: raw.name,
            account: raw.account,
            argv: raw.argv,
            cwd: raw.cwd,
            profile: raw.profile,
            profiles: raw.profiles,
            after: raw.after,
            restart: raw.restart,
            critical: raw.critical,
            env: raw.env,
            ready: raw.ready,
            stop: raw.stop,
        })
    }
}

/// The order to start services in: every service after the ones it names
/// in `after` (Kahn's algorithm, ties by name).
///
/// # Errors
/// Two manifests with one name, or an `after` that names no manifest
/// (`reference_invalid`); a dependency cycle (`manifest_invalid`).
pub fn start_order(services: &[ServiceManifest]) -> Result<Vec<ItemName>, ManifestError> {
    let file = "harness/services";
    let mut names = BTreeSet::new();
    for s in services {
        if !names.insert(s.name.clone()) {
            return Err(ManifestError::reference(
                file,
                format!("two services are named {}", s.name),
            ));
        }
    }
    let mut waiting: BTreeMap<&ItemName, usize> = BTreeMap::new();
    let mut after_me: BTreeMap<&ItemName, Vec<&ItemName>> = BTreeMap::new();
    for s in services {
        let unique: BTreeSet<&ItemName> = s.after.iter().collect();
        for dep in &unique {
            if !names.contains(*dep) {
                return Err(ManifestError::reference(
                    file,
                    format!("{} comes after {dep}, which is not a service", s.name),
                ));
            }
            after_me.entry(dep).or_default().push(&s.name);
        }
        waiting.insert(&s.name, unique.len());
    }
    let mut ready: VecDeque<&ItemName> = waiting
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(name, _)| *name)
        .collect();
    let mut order = Vec::new();
    while let Some(name) = ready.pop_front() {
        order.push(name.clone());
        let mut next: Vec<&ItemName> = Vec::new();
        for dependent in after_me.get(name).into_iter().flatten() {
            if let Some(n) = waiting.get_mut(dependent) {
                *n -= 1;
                if *n == 0 {
                    next.push(dependent);
                }
            }
        }
        next.sort();
        ready.extend(next);
    }
    if order.len() == services.len() {
        Ok(order)
    } else {
        Err(ManifestError::new(
            file,
            "the services' `after` lists form a cycle",
        ))
    }
}
