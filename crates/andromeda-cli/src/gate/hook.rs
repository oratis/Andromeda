//! The hook's inputs (T11 §4.5.1) and the session they map to (§4.5.2 step 3).
//!
//! LISA v0.34.0 passes everything through environment variables; stdin JSON
//! only arrives with upstream change L9.

use std::ffi::OsString;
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

    /// Only the Web chat, where Warden sees every turn, starts untainted
    /// (T11 §4.7).
    pub(crate) fn starts_tainted(self) -> bool {
        self != Self::Web
    }

    fn origin(self) -> Value {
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
    pub(crate) tool_result: Option<String>,
    pub(crate) tool_error: bool,
    pub(crate) session_id: Option<String>,
    pub(crate) andromeda_session: Option<String>,
    pub(crate) lisa_home: Option<PathBuf>,
    pub(crate) project_dir: Option<PathBuf>,
    pub(crate) surface: Option<String>,
    /// Values of [`TOKEN_VARIABLES`] at least 16 bytes long.
    pub(crate) tokens: Vec<String>,
}

impl HookEnv {
    /// Reads the process environment. A variable that is not valid UTF-8 is
    /// an error: the gate does not guess at the bytes of a tool input.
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
                "TOOL_RESULT" => env.tool_result = Some(text()?),
                "TOOL_ERROR" => env.tool_error = text()? == "1",
                "SESSION_ID" => env.session_id = Some(text()?).filter(|id| !id.is_empty()),
                "ANDROMEDA_SESSION" => {
                    env.andromeda_session = Some(text()?).filter(|id| !id.is_empty());
                }
                "LISA_HOME" => env.lisa_home = Some(PathBuf::from(&value)),
                "CLAUDE_PROJECT_DIR" => env.project_dir = Some(PathBuf::from(&value)),
                "ANDROMEDA_LISA_SURFACE" => env.surface = Some(text()?),
                name if TOKEN_VARIABLES.contains(&name) => {
                    if let Some(token) = value.to_str().filter(|token| token.len() >= 16) {
                        env.tokens.push(token.to_owned());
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

/// The policy path of the hook's working directory: the realpath of the
/// nearest existing ancestor, the remaining components appended, then the
/// workspace aliases folded onto `/workspace` (T11 §4.5.1, T02 `PathVars`).
///
/// # Errors
/// Returns why the path cannot be made canonical.
pub(crate) fn canon(path: &Path) -> Result<PathBuf, String> {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("no working directory: {error}"))?
            .join(path)
    };
    let mut existing = path.as_path();
    let mut rest = Vec::new();
    let resolved = loop {
        if let Ok(real) = std::fs::canonicalize(existing) {
            break real;
        }
        let Some(name) = existing.file_name() else {
            return Err(format!("{} has no existing ancestor", path.display()));
        };
        rest.push(name.to_owned());
        existing = existing
            .parent()
            .ok_or_else(|| format!("{} has no existing ancestor", path.display()))?;
    };
    let joined = rest.iter().rev().fold(resolved, |acc, part| acc.join(part));
    path_vars().policy_path(&joined)
}

fn path_vars() -> PathVars {
    let layout = install_layout().unwrap_or(InstallLayout::LinuxFhs);
    let paths =
        Paths::for_layout(&layout).expect("the Linux and FreeBSD layouts need no configuration");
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

/// The Andromeda session of this call: `--session`, else
/// `ANDROMEDA_SESSION`, else the session mapped from LISA's `SESSION_ID`
/// through `client_ref = lisa:<SESSION_ID>` (idempotent on the daemon side).
/// A session created for a surface whose taint sources the gate cannot see
/// is tainted before anything is authorized in it (T11 §4.7).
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
    let client_ref = format!("lisa:{lisa_id}");
    if client_ref.len() > 128
        || !client_ref
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err(SessionFailure::Invalid(format!(
            "LISA session id {lisa_id:?} cannot be a client_ref"
        )));
    }
    let surface = env.surface();
    let body = json!({"origin": surface.origin(), "client_ref": client_ref});
    let response = client
        .exchange(
            Method::Post,
            "/v2/sessions",
            Some(&body),
            Some(crate::client::IO_TIMEOUT),
        )
        .map_err(SessionFailure::Daemon)?;
    let created = response.status == 201;
    let value = client
        .interpret(Method::Post, "/v2/sessions", &response)
        .map_err(SessionFailure::Daemon)?;
    let id: SessionId = value
        .pointer("/session/id")
        .and_then(Value::as_str)
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| SessionFailure::Invalid("the session response has no id".into()))?;
    if created && surface.starts_tainted() {
        let taint = json!({"sources": [{
            "kind": "unknown",
            "reference": format!("taint-untracked:{}", surface.name()),
        }]});
        client
            .send(
                Method::Post,
                &format!("/v2/sessions/{id}/taint"),
                Some(&taint),
            )
            .map_err(SessionFailure::Daemon)?;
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
            vec!["agw_0123456789abcdef0123456789abcdef".to_owned()]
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
    fn non_utf8_variables_are_refused() {
        use std::os::unix::ffi::OsStringExt as _;
        let result = HookEnv::from_vars([(
            OsString::from("TOOL_INPUT"),
            OsString::from_vec(vec![0xff, 0xfe]),
        )]);
        assert!(result.is_err());
    }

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
