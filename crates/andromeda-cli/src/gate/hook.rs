//! The hook's inputs (T11 §4.5.1) and the session they map to (§4.5.2 step 3).
//!
//! LISA v0.34.0 passes everything through environment variables; stdin JSON
//! only arrives with upstream change L9.

use std::ffi::OsString;
use std::io::{BufRead as _, Read as _};
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use andromeda_core::SessionId;
use andromeda_core::paths::{InstallLayout, Paths, install_layout};
use andromeda_policy::PathVars;
use serde_json::{Value, json};

use crate::client::{Client, Method};

/// Variables that carry credentials into the hook (gateway token and LISA's
/// web token). The gate never forwards them; `post` uses them only to redact
/// a tool result that echoes one (T11 §4.5.2).
pub(crate) const TOKEN_VARIABLES: [&str; 5] = [
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "LISA_API_KEY",
    "LISA_WEB_TOKEN",
];

/// Where the LISA process runs (`ANDROMEDA_LISA_SURFACE`, set by andromedad).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Surface {
    Web,
    Cli,
    Prompt,
    Heartbeat,
    Channel,
    /// Not set or not recognised: treated as a surface whose taint sources
    /// the gate cannot see.
    Unknown,
}

impl Surface {
    fn parse(value: Option<&str>) -> Self {
        match value {
            Some("web") => Self::Web,
            Some("cli") => Self::Cli,
            Some("prompt") => Self::Prompt,
            Some("heartbeat") => Self::Heartbeat,
            Some("channel") => Self::Channel,
            _ => Self::Unknown,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Cli => "cli",
            Self::Prompt => "prompt",
            Self::Heartbeat => "heartbeat",
            Self::Channel => "channel",
            Self::Unknown => "unknown",
        }
    }

    /// Only the Web chat, where Warden sees every turn and the gate imports
    /// its record before every authorization (§4.5.2 step 5), starts
    /// untainted (T11 §4.7).
    pub(crate) fn starts_tainted(self) -> bool {
        self != Self::Web
    }

    pub(crate) fn origin(self) -> Value {
        match self {
            Self::Prompt | Self::Heartbeat => json!({"origin": "heartbeat"}),
            _ => json!({"origin": "interactive"}),
        }
    }
}

/// Everything the hook was given.
#[derive(Debug, Clone, Default)]
pub(crate) struct HookEnv {
    pub(crate) tool_name: Option<String>,
    pub(crate) tool_input: Option<String>,
    /// Raw bytes: a result need not be UTF-8, and `post` must redact it
    /// whatever it holds.
    pub(crate) tool_result: Option<Vec<u8>>,
    pub(crate) tool_error: bool,
    pub(crate) session_id: Option<String>,
    /// Kept even when empty: set-but-empty is an error, not "unset".
    pub(crate) andromeda_session: Option<String>,
    pub(crate) project_dir: Option<PathBuf>,
    pub(crate) surface: Option<String>,
    /// Values of [`TOKEN_VARIABLES`] at least 16 bytes long.
    pub(crate) tokens: Vec<Vec<u8>>,
}

impl HookEnv {
    /// Reads the process environment. A variable that is not valid UTF-8 is
    /// an error (the gate does not guess at the bytes of a tool input),
    /// except `TOOL_RESULT` and the token variables, which are bytes.
    ///
    /// # Errors
    /// Returns the name of the first variable that is not UTF-8.
    pub(crate) fn from_process() -> Result<Self, String> {
        Self::from_vars(std::env::vars_os())
    }

    pub(crate) fn from_vars(
        vars: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Result<Self, String> {
        let mut env = Self::default();
        for (key, value) in vars {
            let Some(key) = key.to_str() else { continue };
            let text = || {
                value
                    .to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{key} is not valid UTF-8"))
            };
            match key {
                "TOOL_NAME" => env.tool_name = Some(text()?),
                "TOOL_INPUT" => env.tool_input = Some(text()?),
                "TOOL_RESULT" => env.tool_result = Some(value.into_vec()),
                "TOOL_ERROR" => env.tool_error = text()? == "1",
                "SESSION_ID" => env.session_id = Some(text()?).filter(|id| !id.is_empty()),
                "ANDROMEDA_SESSION" => env.andromeda_session = Some(text()?),
                "CLAUDE_PROJECT_DIR" => env.project_dir = Some(PathBuf::from(&value)),
                "ANDROMEDA_LISA_SURFACE" => env.surface = Some(text()?),
                name if TOKEN_VARIABLES.contains(&name) => {
                    let token = value.into_vec();
                    if token.len() >= 16 {
                        env.tokens.push(token);
                    }
                }
                _ => {}
            }
        }
        Ok(env)
    }

    pub(crate) fn surface(&self) -> Surface {
        Surface::parse(self.surface.as_deref())
    }

    /// `TOOL_INPUT` as JSON; missing or the literal `undefined` is `{}`
    /// (LISA passes `input ?? {}` for MCP calls).
    ///
    /// # Errors
    /// Returns the parse error when the input is not JSON.
    pub(crate) fn input(&self) -> Result<Value, String> {
        match self.tool_input.as_deref() {
            None | Some("undefined") => Ok(json!({})),
            Some(text) => serde_json::from_str(text)
                .map_err(|error| format!("TOOL_INPUT is not JSON: {error}")),
        }
    }
}

/// Longest path the gate resolves, in bytes.
const MAX_PATH_BYTES: usize = 4096;

/// The physical path `path` names, component by component: an existing
/// component is resolved through its symbolic links (`canonicalize`), so a
/// later `..` goes to its real parent; a component that does not exist yet
/// is appended as written, and a `..` after it only removes it again (it
/// cannot be a link). A dangling link is refused: a write through it would
/// land somewhere the policy never saw. Relative paths start at the process
/// working directory (T11 §4.5.1).
///
/// # Errors
/// Returns why the path cannot be resolved.
pub(crate) fn physical(path: &Path) -> Result<PathBuf, String> {
    if path.as_os_str().len() > MAX_PATH_BYTES {
        return Err(format!("a path longer than {MAX_PATH_BYTES} bytes"));
    }
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("no working directory: {error}"))?
            .join(path)
    };
    let mut current = PathBuf::from("/");
    let mut missing = 0usize;
    for component in path.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                current = PathBuf::from("/");
                missing = 0;
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                current.pop();
                missing = missing.saturating_sub(1);
            }
            std::path::Component::Normal(name) => {
                let candidate = current.join(name);
                if missing > 0 {
                    current = candidate;
                    missing += 1;
                    continue;
                }
                match std::fs::canonicalize(&candidate) {
                    Ok(real) => current = real,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        if std::fs::symlink_metadata(&candidate).is_ok() {
                            return Err(format!(
                                "{} is a dangling symbolic link",
                                candidate.display()
                            ));
                        }
                        current = candidate;
                        missing = 1;
                    }
                    Err(error) => {
                        return Err(format!("cannot resolve {}: {error}", candidate.display()));
                    }
                }
            }
        }
    }
    Ok(current)
}

/// The workspace aliases folded onto `/workspace` (T02 `PathVars`).
///
/// # Errors
/// Returns why the path cannot be expressed as a policy path.
pub(crate) fn fold(path: &Path) -> Result<PathBuf, String> {
    path_vars().policy_path(path)
}

/// The policy path of a path: [`physical`], then [`fold`] (T11 §4.5.1).
///
/// # Errors
/// Returns why the path cannot be made canonical.
pub(crate) fn canon(path: &Path) -> Result<PathBuf, String> {
    fold(&physical(path)?)
}

fn paths() -> Paths {
    let layout = install_layout().unwrap_or(InstallLayout::LinuxFhs);
    Paths::for_layout(&layout).expect("the Linux and FreeBSD layouts need no configuration")
}

/// `LISA_HOME` from the install layout (00 §3), never from the hook's
/// environment, which LISA controls.
pub(crate) fn lisa_home() -> PathBuf {
    // Test builds only: black-box tests point the gate at a temporary
    // home. Release builds do not contain this.
    #[cfg(debug_assertions)]
    if let Some(home) = std::env::var_os("ANDROMEDA_TEST_LISA_HOME") {
        return PathBuf::from(home);
    }
    paths().lisa_home()
}

/// How LISA's session log says the session was created (T11 F13).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SessionLog {
    /// No log yet, or no `danger-full-access`.
    Sandboxed,
    /// `sandboxMode == "danger-full-access"`: `bash` bypasses the shim.
    FullAccess,
}

/// Reads only the first line of `<lisa_home>/sessions/<id>.jsonl`, at most
/// 64 KiB.
///
/// # Errors
/// Returns why a log that exists cannot be read as JSON; the caller fails
/// closed.
pub(crate) fn session_log(lisa_home: &Path, id: &str) -> Result<SessionLog, String> {
    const MAX_LINE: u64 = 64 * 1024;
    if id.is_empty() || id.contains('/') || id.contains("..") || id.contains('\0') {
        return Err(format!("LISA session id {id:?} is not a file name"));
    }
    let path = lisa_home.join("sessions").join(format!("{id}.jsonl"));
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SessionLog::Sandboxed);
        }
        Err(error) => return Err(format!("cannot read the LISA session log: {error}")),
    };
    let mut first = Vec::new();
    std::io::BufReader::new(file)
        .take(MAX_LINE)
        .read_until(b'\n', &mut first)
        .map_err(|error| format!("cannot read the LISA session log: {error}"))?;
    if first.iter().all(u8::is_ascii_whitespace) {
        return Ok(SessionLog::Sandboxed);
    }
    let value: Value = serde_json::from_slice(&first)
        .map_err(|error| format!("the LISA session log does not start with JSON: {error}"))?;
    Ok(
        if value.get("sandboxMode").and_then(Value::as_str) == Some("danger-full-access") {
            SessionLog::FullAccess
        } else {
            SessionLog::Sandboxed
        },
    )
}

fn path_vars() -> PathVars {
    let paths = paths();
    let workspace = paths.workspace();
    PathVars {
        andromeda_home: paths.home().to_path_buf(),
        lisa_home: paths.lisa_home(),
        aliases: paths
            .workspace_aliases()
            .into_iter()
            .map(|alias| (alias, workspace.clone()))
            .collect(),
        workspace,
    }
}

/// Why the gate could not establish a session.
#[derive(Debug)]
pub(crate) enum SessionFailure {
    /// No `--session`, `ANDROMEDA_SESSION` or `SESSION_ID`.
    Missing,
    Invalid(String),
    Daemon(crate::client::ClientError),
}

/// Whether [`resolve_session`] maps this call's session from LISA's
/// `SESSION_ID` through its `client_ref`: only such a session may be
/// replaced by its successor when it expires (T03-8). A session named by
/// `--session` or `ANDROMEDA_SESSION` never is.
pub(crate) fn mapped(flag: Option<&str>, env: &HookEnv) -> bool {
    flag.is_none() && env.andromeda_session.is_none()
}

/// The Andromeda session of this call: `--session`, else
/// `ANDROMEDA_SESSION` (set but empty is an error, not a fallback), else the
/// session mapped from LISA's `SESSION_ID` through
/// `client_ref = lisa:<SESSION_ID>` (idempotent on the daemon side).
///
/// A session of a surface that starts tainted is tainted before anything is
/// authorized in it (T11 §4.7), on every resolution and not only when it
/// was just created: an earlier hook may have created it and been
/// interrupted before its taint request went through. The taint is skipped
/// only when the returned session already carries the source.
pub(crate) fn resolve_session(
    client: &Client,
    flag: Option<&str>,
    env: &HookEnv,
) -> Result<SessionId, SessionFailure> {
    if let Some(text) = flag.or(env.andromeda_session.as_deref()) {
        return text
            .parse()
            .map_err(|_| SessionFailure::Invalid(format!("{text:?} is not a session id")));
    }
    let lisa_id = env.session_id.as_deref().ok_or(SessionFailure::Missing)?;
    // No `:` in the id, so `lisa:<id>` can never equal the shim's fallback
    // references such as `lisa:<id>:subagent`.
    let client_ref = format!("lisa:{lisa_id}");
    if client_ref.len() > 128
        || !lisa_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(SessionFailure::Invalid(format!(
            "LISA session id {lisa_id:?} cannot be a client_ref"
        )));
    }
    let surface = env.surface();
    let reference = surface
        .starts_tainted()
        .then(|| format!("taint-untracked:{}", surface.name()));
    open_session(client, &surface.origin(), &client_ref, reference.as_deref())
}

/// `POST /v2/sessions` for `client_ref` (idempotent on the daemon side),
/// then the `unknown` taint `taint` unless the returned session already
/// carries that reference. The taint is written on every call, not only
/// when the session was just created: an earlier caller may have been
/// interrupted between the two requests, and every later call then gets a
/// 200 (T11 §4.7). Shared by the gate and the exec shim's fallback sessions.
///
/// # Errors
/// [`SessionFailure::Invalid`] for an unusable `client_ref` or response,
/// [`SessionFailure::Daemon`] when a request fails.
pub(crate) fn open_session(
    client: &Client,
    origin: &Value,
    client_ref: &str,
    taint: Option<&str>,
) -> Result<SessionId, SessionFailure> {
    if client_ref.len() > 128
        || !client_ref
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err(SessionFailure::Invalid(format!(
            "{client_ref:?} cannot be a client_ref"
        )));
    }
    let body = json!({"origin": origin, "client_ref": client_ref});
    let value = client
        .send(Method::Post, "/v2/sessions", Some(&body))
        .map_err(SessionFailure::Daemon)?;
    let id: SessionId = value
        .pointer("/session/id")
        .and_then(Value::as_str)
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| SessionFailure::Invalid("the session response has no id".into()))?;
    if let Some(reference) = taint {
        let already = value
            .pointer("/session/taint/sources")
            .and_then(Value::as_array)
            .is_some_and(|sources| {
                sources.iter().any(|source| {
                    source.get("reference").and_then(Value::as_str) == Some(reference)
                })
            });
        if !already {
            let taint = json!({"sources": [{"kind": "unknown", "reference": reference}]});
            client
                .send(
                    Method::Post,
                    &format!("/v2/sessions/{id}/taint"),
                    Some(&taint),
                )
                .map_err(SessionFailure::Daemon)?;
        }
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HookEnv {
        HookEnv::from_vars(
            pairs
                .iter()
                .map(|(key, value)| (OsString::from(key), OsString::from(value))),
        )
        .unwrap()
    }

    #[test]
    fn the_hook_environment_is_read_as_documented() {
        let parsed = env(&[
            ("TOOL_NAME", "bash"),
            ("TOOL_INPUT", "{\"command\":\"cargo test\"}"),
            ("TOOL_ERROR", "1"),
            ("SESSION_ID", "1764774000-a1b2c3"),
            ("ANDROMEDA_LISA_SURFACE", "web"),
            ("LISA_API_KEY", "agw_0123456789abcdef0123456789abcdef"),
            ("OPENAI_API_KEY", "short"),
            ("UNRELATED", "x"),
        ]);
        assert_eq!(parsed.tool_name.as_deref(), Some("bash"));
        assert!(parsed.tool_error);
        assert_eq!(parsed.surface(), Surface::Web);
        assert_eq!(
            parsed.tokens,
            vec![b"agw_0123456789abcdef0123456789abcdef".to_vec()]
        );
        assert_eq!(parsed.input().unwrap(), json!({"command": "cargo test"}));
    }

    #[test]
    fn missing_or_undefined_input_is_an_empty_object_and_garbage_is_an_error() {
        assert_eq!(env(&[]).input().unwrap(), json!({}));
        assert_eq!(
            env(&[("TOOL_INPUT", "undefined")]).input().unwrap(),
            json!({})
        );
        assert!(env(&[("TOOL_INPUT", "{not json")]).input().is_err());
    }

    #[test]
    fn non_utf8_variables_are_refused_but_results_are_bytes() {
        let result = HookEnv::from_vars([(
            OsString::from("TOOL_INPUT"),
            OsString::from_vec(vec![0xff, 0xfe]),
        )]);
        assert!(result.is_err());
        let env = HookEnv::from_vars([
            (
                OsString::from("TOOL_RESULT"),
                OsString::from_vec(vec![0xff, b'a']),
            ),
            (OsString::from("ANDROMEDA_SESSION"), OsString::new()),
        ])
        .unwrap();
        assert_eq!(env.tool_result, Some(vec![0xff, b'a']));
        assert_eq!(
            env.andromeda_session.as_deref(),
            Some(""),
            "kept, to be refused"
        );
    }

    #[test]
    fn the_session_log_is_read_by_its_first_line_only() {
        let home = tempfile::TempDir::new().unwrap();
        let sessions = home.path().join("sessions");
        std::fs::create_dir(&sessions).unwrap();
        std::fs::write(
            sessions.join("full.jsonl"),
            "{\"sandboxMode\":\"danger-full-access\"}\n{\"role\":\"user\"}\n",
        )
        .unwrap();
        std::fs::write(
            sessions.join("ok.jsonl"),
            b"{\"sandboxMode\":\"workspace-write\"}\n\xff\xfe not utf-8 later\n",
        )
        .unwrap();
        std::fs::write(sessions.join("bad.jsonl"), b"\xff\xfe\n").unwrap();
        std::fs::write(sessions.join("empty.jsonl"), "").unwrap();
        let mut huge = vec![b'{'; 70 * 1024];
        huge.push(b'\n');
        std::fs::write(sessions.join("huge.jsonl"), huge).unwrap();
        assert_eq!(session_log(home.path(), "full"), Ok(SessionLog::FullAccess));
        assert_eq!(session_log(home.path(), "ok"), Ok(SessionLog::Sandboxed));
        assert_eq!(
            session_log(home.path(), "missing"),
            Ok(SessionLog::Sandboxed)
        );
        assert_eq!(session_log(home.path(), "empty"), Ok(SessionLog::Sandboxed));
        assert!(
            session_log(home.path(), "bad").is_err(),
            "unreadable fails closed"
        );
        assert!(
            session_log(home.path(), "huge").is_err(),
            "at most 64 KiB is read"
        );
        assert!(session_log(home.path(), "../x").is_err());
    }

    /// With the Warden import in place (T11-8), only Web starts untainted.
    #[test]
    fn only_the_web_surface_starts_untainted() {
        for (value, tainted) in [
            ("web", false),
            ("cli", true),
            ("prompt", true),
            ("heartbeat", true),
            ("channel", true),
            ("", true),
            ("WEB", true),
        ] {
            assert_eq!(
                Surface::parse(Some(value)).starts_tainted(),
                tainted,
                "{value}"
            );
        }
        assert!(Surface::parse(None).starts_tainted());
    }

    /// Adversarial (#132 review): `..` after a link goes to the link
    /// target's parent, not the link's; `..` after a missing component only
    /// removes it; a dangling link is refused.
    #[test]
    fn dot_dot_follows_the_physical_parent() {
        let temp = tempfile::TempDir::new().unwrap();
        let real = std::fs::canonicalize(temp.path()).unwrap();
        std::fs::create_dir_all(real.join("elsewhere/sub")).unwrap();
        std::fs::create_dir(real.join("work")).unwrap();
        std::os::unix::fs::symlink(real.join("elsewhere/sub"), real.join("work/link")).unwrap();
        assert_eq!(
            physical(&real.join("work/link/../f")).unwrap(),
            real.join("elsewhere/f"),
            "not work/f, which a textual fold would give"
        );
        assert_eq!(
            physical(&real.join("work/new/deeper/../../link/x")).unwrap(),
            real.join("elsewhere/sub/x")
        );
        std::os::unix::fs::symlink(real.join("nowhere"), real.join("work/dangling")).unwrap();
        assert!(physical(&real.join("work/dangling")).is_err());
        assert!(physical(&real.join("work/dangling/x")).is_err());
        assert!(physical(Path::new(&format!("/{}", "a/".repeat(3000)))).is_err());
    }

    #[test]
    fn canon_resolves_links_and_missing_tails() {
        let temp = tempfile::TempDir::new().unwrap();
        let real = std::fs::canonicalize(temp.path()).unwrap();
        std::fs::create_dir(real.join("repo")).unwrap();
        std::os::unix::fs::symlink(real.join("repo"), real.join("link")).unwrap();
        assert_eq!(
            canon(&real.join("link/src/new.rs")).unwrap(),
            real.join("repo/src/new.rs")
        );
        assert_eq!(canon(&real.join("repo")).unwrap(), real.join("repo"));
    }
}
