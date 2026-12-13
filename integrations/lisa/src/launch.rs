//! The built-in `lisa` service (T11 §4.2.2–§4.2.4): what to run, with
//! which environment, and preflight checks P1 and P5 as pure decisions.
//!
//! `andromedad`'s service-request builder (T04-6 part 2) calls these. This
//! module spawns nothing and connects nowhere: it says what the command
//! line and the environment are, and whether what the daemon read (the
//! installed `package.json`, `node --version`, the health answer, the
//! `X-Lisa-API-Version` header) matches `lisa.lock.toml`.
//!
//! - [`argv`], [`cwd`] and the constants give §4.2.2's manifest facts. The
//!   install locations come from [`Paths`], never from literal paths.
//! - [`environment`] is §4.2.3: the inherited environment is never used; the
//!   fixed variables, then the gateway's resolved model variables (T05
//!   `LisaModelEnv`, applied as given), then nothing else. A model variable
//!   that would replace a fixed one, a variable LISA must never see, or a
//!   web token that is not 32 bytes of hex refuses the start.
//! - [`check_installed`] (P1) and [`check_ready`] (P5) compare with
//!   [`Lock`]; a mismatch is a [`PreflightError`] naming the check, what
//!   was expected and what was found, for the `service.exited` audit record.

use std::collections::BTreeMap;
use std::path::PathBuf;

use andromeda_core::paths::Paths;
use serde::Deserialize;
use thiserror::Error;

/// The service's name (T04 §4.6, built-in).
pub const SERVICE: &str = "lisa";
/// `serve --web --port` and `LISA_PORT` (`src/sandbox/protect.ts:63`).
pub const PORT: u16 = 5757;
/// Node's heap limit in MiB: the target of 02 §10 (LISA ≤ 350 MB).
pub const NODE_HEAP_MIB: u32 = 256;
/// The readiness probe's path and timeout (F22: `200 {"ok":true}`).
pub const READY_PATH: &str = "/healthz";
pub const READY_TIMEOUT_SECONDS: u32 = 30;
/// LISA closes its server on TERM (`src/web/shutdown.ts`).
pub const STOP_SIGNAL: &str = "TERM";
pub const STOP_GRACE_SECONDS: u32 = 10;

/// The shipped `lisa.lock.toml`.
pub const LOCK: &str = include_str!("../lisa.lock.toml");

/// `lisa.lock.toml`: the versions this build is checked against (T11
/// §4.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Lock {
    pub schema: u32,
    pub lisa: LockedLisa,
    pub node: LockedNode,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LockedLisa {
    pub version: String,
    /// The expected `X-Lisa-API-Version`.
    pub api_version: String,
    pub plugin_format: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LockedNode {
    pub version: String,
}

impl Lock {
    /// Parses a lock file; unknown keys are allowed (the file also records
    /// the repository, commit and checksums for other readers).
    ///
    /// # Errors
    /// Returns the parser's description when the text is not such a file.
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|error| error.to_string())
    }

    /// The lock this build ships.
    ///
    /// # Panics
    /// Never for the shipped file: a test parses it.
    #[must_use]
    pub fn shipped() -> Self {
        Self::parse(LOCK).expect("the shipped lisa.lock.toml parses")
    }
}

/// Node, as T12 installs it under the package's library directory.
#[must_use]
pub fn node_binary(paths: &Paths) -> PathBuf {
    paths.lib_dir().join("node/bin/node")
}

/// The installed LISA package (its `package.json` is P1's input).
#[must_use]
pub fn lisa_package(paths: &Paths) -> PathBuf {
    paths.lib_dir().join("lisa/node_modules/@oratis/lisa")
}

/// §4.2.2's command line: `node --max-old-space-size=256 …/dist/cli.js
/// serve --web --host 127.0.0.1 --port 5757 --no-idle`.
#[must_use]
pub fn argv(paths: &Paths) -> Vec<String> {
    let path = |path: PathBuf| path.to_string_lossy().into_owned();
    vec![
        path(node_binary(paths)),
        format!("--max-old-space-size={NODE_HEAP_MIB}"),
        path(lisa_package(paths).join("dist/cli.js")),
        "serve".to_owned(),
        "--web".to_owned(),
        "--host".to_owned(),
        "127.0.0.1".to_owned(),
        "--port".to_owned(),
        PORT.to_string(),
        "--no-idle".to_owned(),
    ]
}

/// The service runs in the workspace.
#[must_use]
pub fn cwd(paths: &Paths) -> PathBuf {
    paths.workspace()
}

/// The readiness target: `http://127.0.0.1:5757/healthz`.
#[must_use]
pub fn ready_target() -> String {
    format!("http://127.0.0.1:{PORT}{READY_PATH}")
}

/// Variables LISA must never get, beyond T05's `LisaModelEnv.unset` list
/// (T11 §4.2.3): they would widen its tools, point it at its source tree,
/// switch off its own supervision or network rules, inject Node options,
/// or pin `serve --web` (a multi-session process) to one session.
pub const NEVER: [&str; 6] = [
    "LISA_AUTONOMOUS_FULL_TOOLS",
    "LISA_SOURCE_ROOT",
    "LISA_SUPERVISED",
    "LISA_SANDBOX_NETWORK",
    "NODE_OPTIONS",
    "ANDROMEDA_SESSION",
];

/// Why the environment could not be built: the start is refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LaunchError {
    #[error("the model environment sets {0}, which the service's own environment sets")]
    Overrides(String),
    #[error("{0} must never reach LISA (T11 §4.2.3)")]
    Forbidden(String),
    #[error("the model environment both sets and unsets {0}")]
    SetAndUnset(String),
    #[error("lisa_web_token is not 32 bytes of lowercase hex")]
    WebToken,
    #[error("a path for the environment is not UTF-8: {0}")]
    NotUtf8(String),
}

/// §4.2.3's environment for one start of `lisa`.
///
/// - `model_set`: the gateway's resolved `LisaModelEnv` variables, the
///   token already substituted (T05 §4.5.4);
/// - `model_unset`: its `unset` list, none of which may appear;
/// - `web_token`: the kernel secret `lisa_web_token`.
///
/// # Errors
/// Returns a [`LaunchError`]: the service is not started.
pub fn environment(
    paths: &Paths,
    model_set: &[(String, String)],
    model_unset: &[&str],
    web_token: &str,
) -> Result<BTreeMap<String, String>, LaunchError> {
    if web_token.len() != 64
        || !web_token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(LaunchError::WebToken);
    }
    let own = [
        ("LISA_PORT", PORT.to_string()),
        ("LISA_WEB_TOKEN", web_token.to_owned()),
        ("ANDROMEDA_LISA_SURFACE", "web".to_owned()),
    ];
    assemble(paths, &own, model_set, model_unset, &NEVER)
}

/// The environment of one LISA process (T11 §4.2.3): the fixed variables
/// every LISA process gets, then `own` (what this kind of process adds),
/// then the gateway's model variables. Nothing may replace another, and no
/// name in `never` or `model_unset` may appear.
pub(crate) fn assemble(
    paths: &Paths,
    own: &[(&str, String)],
    model_set: &[(String, String)],
    model_unset: &[&str],
    never: &[&str],
) -> Result<BTreeMap<String, String>, LaunchError> {
    let text = |path: PathBuf| {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| LaunchError::NotUtf8(path.display().to_string()))
    };
    let home = paths.lisa_home();
    let node_bin = node_binary(paths)
        .parent()
        .map(PathBuf::from)
        .unwrap_or_default();
    let mut env = BTreeMap::new();
    for (key, value) in [
        ("LISA_HOME", text(home.clone())?),
        ("HOME", text(home.join(".home"))?),
        ("XDG_CONFIG_HOME", text(home.join(".home/.config"))?),
        ("XDG_CACHE_HOME", text(home.join(".cache"))?),
        ("XDG_STATE_HOME", text(home.join(".local/state"))?),
        ("XDG_DATA_HOME", text(home.join(".local/share"))?),
        ("TMPDIR", "/tmp".to_owned()),
        (
            "PATH",
            format!(
                "{}:{}:/usr/local/bin:/usr/bin:/bin",
                text(paths.lisa_shim_bin())?,
                text(node_bin)?
            ),
        ),
        ("LANG", "C.UTF-8".to_owned()),
        ("TZ", "UTC".to_owned()),
        ("NODE_ENV", "production".to_owned()),
        ("LISA_SANDBOX_MODE", "workspace-write".to_owned()),
        ("LISA_APPROVAL", "warden".to_owned()),
        ("LISA_CHAT_WORKSPACE", text(paths.workspace())?),
        ("ANDROMEDA_SOCKET", text(paths.control_socket())?),
    ] {
        env.insert(key.to_owned(), value);
    }
    for (key, value) in own {
        if env.insert((*key).to_owned(), value.clone()).is_some() {
            return Err(LaunchError::Overrides((*key).to_owned()));
        }
    }
    for (key, value) in model_set {
        if never.contains(&key.as_str()) {
            return Err(LaunchError::Forbidden(key.clone()));
        }
        if model_unset.contains(&key.as_str()) {
            return Err(LaunchError::SetAndUnset(key.clone()));
        }
        if env.insert(key.clone(), value.clone()).is_some() {
            return Err(LaunchError::Overrides(key.clone()));
        }
    }
    if let Some(key) = env
        .keys()
        .find(|key| never.contains(&key.as_str()) || model_unset.contains(&key.as_str()))
    {
        return Err(LaunchError::Forbidden(key.clone()));
    }
    Ok(env)
}

/// A preflight mismatch: the service is `Failed` and `service.exited`
/// records this (T11 §4.2.4).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("preflight {check}: expected {expected}, found {found}")]
pub struct PreflightError {
    /// `P1` or `P5`.
    pub check: &'static str,
    pub expected: String,
    pub found: String,
}

fn mismatch(
    check: &'static str,
    expected: impl Into<String>,
    found: impl Into<String>,
) -> PreflightError {
    PreflightError {
        check,
        expected: expected.into(),
        found: found.into(),
    }
}

/// At most this much of what was found goes into an error.
const FOUND_CHARS: usize = 80;

fn shown(text: &str) -> String {
    text.chars()
        .take(FOUND_CHARS)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// P1: the installed `package.json`'s `version` is the locked LISA
/// version, and `node --version` prints the locked Node version.
///
/// # Errors
/// Returns the first mismatch.
pub fn check_installed(
    lock: &Lock,
    package_json: &[u8],
    node_version: &str,
) -> Result<(), PreflightError> {
    let installed = serde_json::from_slice::<serde_json::Value>(package_json)
        .ok()
        .and_then(|package| package["version"].as_str().map(str::to_owned));
    match installed {
        Some(version) if version == lock.lisa.version => {}
        Some(version) => {
            return Err(mismatch(
                "P1",
                format!("LISA {}", lock.lisa.version),
                format!("LISA {}", shown(&version)),
            ));
        }
        None => {
            return Err(mismatch(
                "P1",
                format!("LISA {}", lock.lisa.version),
                "a package.json without a version",
            ));
        }
    }
    let node = node_version.trim();
    if node.strip_prefix('v') != Some(lock.node.version.as_str()) {
        return Err(mismatch(
            "P1",
            format!("node v{}", lock.node.version),
            format!("node {}", shown(node)),
        ));
    }
    Ok(())
}

/// P5: `GET /healthz` answered 200 with `{"ok":true}`, and the
/// authenticated `GET /api/client-capabilities` carried the locked
/// `X-Lisa-API-Version`.
///
/// # Errors
/// Returns the first mismatch.
pub fn check_ready(
    lock: &Lock,
    health_status: u16,
    health_body: &[u8],
    api_version: Option<&str>,
) -> Result<(), PreflightError> {
    let ok = serde_json::from_slice::<serde_json::Value>(health_body)
        .is_ok_and(|body| body["ok"] == serde_json::Value::Bool(true));
    if health_status != 200 || !ok {
        return Err(mismatch(
            "P5",
            "GET /healthz: 200 {\"ok\":true}",
            format!(
                "{health_status} {}",
                shown(&String::from_utf8_lossy(health_body))
            ),
        ));
    }
    match api_version.map(str::trim) {
        Some(version) if version == lock.lisa.api_version => Ok(()),
        found => Err(mismatch(
            "P5",
            format!("X-Lisa-API-Version {}", lock.lisa.api_version),
            found.map_or_else(
                || "no X-Lisa-API-Version".to_owned(),
                |v| format!("X-Lisa-API-Version {}", shown(v)),
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn paths() -> Paths {
        Paths::for_layout(&andromeda_core::paths::InstallLayout::LinuxFhs).unwrap()
    }

    fn model() -> Vec<(String, String)> {
        [
            ("ANTHROPIC_BASE_URL", "http://127.0.0.1:7780/anthropic"),
            ("ANTHROPIC_API_KEY", "agw_token"),
            ("LISA_MODEL", "claude-sonnet-4-5"),
            ("LISA_MODEL_SMALL", "claude-haiku-4-5"),
            ("NO_PROXY", "127.0.0.1,localhost,::1"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
    }

    #[test]
    fn the_shipped_lock_parses() {
        let lock = Lock::shipped();
        assert_eq!(lock.schema, 1);
        assert_eq!(lock.lisa.version, "0.34.0");
        assert_eq!(lock.lisa.api_version, "1");
        assert_eq!(lock.node.version, "24.23.0");
    }

    /// T11 §4.2.2, on the Linux layout.
    #[test]
    fn the_command_line_is_the_manifests() {
        let paths = paths();
        let argv = argv(&paths);
        assert!(argv[0].ends_with("/node/bin/node"), "{argv:?}");
        assert!(argv[0].starts_with(paths.lib_dir().to_str().unwrap()));
        assert_eq!(argv[1], "--max-old-space-size=256");
        assert!(argv[2].ends_with("/lisa/node_modules/@oratis/lisa/dist/cli.js"));
        assert_eq!(
            argv[3..],
            [
                "serve",
                "--web",
                "--host",
                "127.0.0.1",
                "--port",
                "5757",
                "--no-idle"
            ]
        );
        assert_eq!(cwd(&paths), paths.workspace());
        assert_eq!(ready_target(), "http://127.0.0.1:5757/healthz");
    }

    /// T11 §4.2.3, variable by variable.
    #[test]
    fn the_environment_is_the_table_and_the_model_variables() {
        let paths = paths();
        let env = environment(&paths, &model(), &["GOOGLE_API_KEY"], TOKEN).unwrap();
        let home = paths.lisa_home();
        let get = |key: &str| env.get(key).map(String::as_str);
        assert_eq!(get("LISA_HOME"), home.to_str());
        assert_eq!(get("HOME"), home.join(".home").to_str());
        assert_eq!(get("XDG_CONFIG_HOME"), home.join(".home/.config").to_str());
        assert_eq!(get("XDG_CACHE_HOME"), home.join(".cache").to_str());
        assert_eq!(get("XDG_STATE_HOME"), home.join(".local/state").to_str());
        assert_eq!(get("XDG_DATA_HOME"), home.join(".local/share").to_str());
        assert_eq!(get("TMPDIR"), Some("/tmp"));
        let path = get("PATH").unwrap();
        assert!(
            path.starts_with(paths.lisa_shim_bin().to_str().unwrap()),
            "shims first: {path}"
        );
        assert!(path.ends_with(":/usr/local/bin:/usr/bin:/bin"), "{path}");
        assert_eq!(get("LANG"), Some("C.UTF-8"));
        assert_eq!(get("TZ"), Some("UTC"));
        assert_eq!(get("NODE_ENV"), Some("production"));
        assert_eq!(get("LISA_SANDBOX_MODE"), Some("workspace-write"));
        assert_eq!(get("LISA_APPROVAL"), Some("warden"));
        assert_eq!(get("LISA_CHAT_WORKSPACE"), paths.workspace().to_str());
        assert_eq!(get("LISA_PORT"), Some("5757"));
        assert_eq!(get("LISA_WEB_TOKEN"), Some(TOKEN));
        assert_eq!(get("ANDROMEDA_SOCKET"), paths.control_socket().to_str());
        assert_eq!(get("ANDROMEDA_LISA_SURFACE"), Some("web"));
        assert_eq!(get("LISA_MODEL_SMALL"), Some("claude-haiku-4-5"));
        assert_eq!(get("ANTHROPIC_API_KEY"), Some("agw_token"));
        // Not set: LISA_EDITION until L1 lands, and nothing else.
        assert_eq!(get("LISA_EDITION"), None);
        assert_eq!(env.len(), 18 + model().len());
    }

    /// Adversarial (T11 §4.2.3): the model environment cannot replace the
    /// service's own variables, nor bring in what LISA must never see.
    #[test]
    fn the_model_environment_cannot_widen_the_service() {
        let paths = paths();
        for key in [
            "PATH",
            "LISA_HOME",
            "LISA_APPROVAL",
            "LISA_SANDBOX_MODE",
            "ANDROMEDA_SOCKET",
            "LISA_WEB_TOKEN",
        ] {
            let mut model = model();
            model.push((key.to_owned(), "x".to_owned()));
            assert_eq!(
                environment(&paths, &model, &[], TOKEN),
                Err(LaunchError::Overrides(key.to_owned())),
                "{key}"
            );
        }
        for key in NEVER {
            let mut model = model();
            model.push((key.to_owned(), "1".to_owned()));
            assert_eq!(
                environment(&paths, &model, &[], TOKEN),
                Err(LaunchError::Forbidden(key.to_owned())),
                "{key}"
            );
        }
        let mut model = model();
        model.push(("GOOGLE_API_KEY".to_owned(), "k".to_owned()));
        assert_eq!(
            environment(&paths, &model, &["GOOGLE_API_KEY"], TOKEN),
            Err(LaunchError::SetAndUnset("GOOGLE_API_KEY".to_owned()))
        );
        // An unset list that names one of the service's own variables is a
        // gateway bug, and refuses too.
        assert_eq!(
            environment(&paths, &[], &["NODE_ENV"], TOKEN),
            Err(LaunchError::Forbidden("NODE_ENV".to_owned()))
        );
        for token in [
            "",
            "short",
            &TOKEN.to_uppercase(),
            &format!("{TOKEN}0"),
            &TOKEN.replace('0', "g"),
        ] {
            assert_eq!(
                environment(&paths, &model, &[], token),
                Err(LaunchError::WebToken),
                "{token}"
            );
        }
    }

    /// P1 (T11 §4.2.4).
    #[test]
    fn p1_compares_the_installed_versions() {
        let lock = Lock::shipped();
        assert_eq!(
            check_installed(
                &lock,
                br#"{"name":"@oratis/lisa","version":"0.34.0"}"#,
                "v24.23.0\n"
            ),
            Ok(())
        );
        let error = check_installed(&lock, br#"{"version":"0.35.0"}"#, "v24.23.0").unwrap_err();
        assert_eq!(
            error.to_string(),
            "preflight P1: expected LISA 0.34.0, found LISA 0.35.0"
        );
        let error = check_installed(&lock, b"not json", "v24.23.0").unwrap_err();
        assert_eq!(error.found, "a package.json without a version");
        let error = check_installed(&lock, br#"{"version":"0.34.0"}"#, "v22.0.0").unwrap_err();
        assert_eq!(
            error.to_string(),
            "preflight P1: expected node v24.23.0, found node v22.0.0"
        );
        let error = check_installed(&lock, br#"{"version":"0.34.0"}"#, "24.23.0").unwrap_err();
        assert_eq!(error.found, "node 24.23.0");
        // What was found is cut and made printable for the audit record.
        let error =
            check_installed(&lock, br#"{"version":"0.34.0\u001b[2J"}"#, "v24.23.0").unwrap_err();
        assert_eq!(error.found, "LISA 0.34.0?[2J");
    }

    /// P5 (T11 §4.2.4): v0.34.0 answers `X-Lisa-API-Version: 1`.
    #[test]
    fn p5_wants_health_and_the_locked_api_version() {
        let lock = Lock::shipped();
        assert_eq!(
            check_ready(&lock, 200, br#"{"ok":true}"#, Some("1")),
            Ok(())
        );
        assert_eq!(
            check_ready(&lock, 200, br#"{"ok":true}"#, Some(" 1 ")),
            Ok(())
        );
        for (status, body) in [
            (503, &br#"{"ok":true}"#[..]),
            (200, br#"{"ok":false}"#),
            (200, b"ok"),
        ] {
            let error = check_ready(&lock, status, body, Some("1")).unwrap_err();
            assert_eq!(error.check, "P5");
            assert!(error.found.starts_with(&status.to_string()), "{error}");
        }
        let error = check_ready(&lock, 200, br#"{"ok":true}"#, Some("2")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "preflight P5: expected X-Lisa-API-Version 1, found X-Lisa-API-Version 2"
        );
        let error = check_ready(&lock, 200, br#"{"ok":true}"#, None).unwrap_err();
        assert_eq!(error.found, "no X-Lisa-API-Version");
    }
}
