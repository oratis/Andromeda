//! The environment of an execution (T06 §4.12.4). It starts from a fixed
//! minimum; callers can add non-reserved variables; the executor alone
//! sets the reserved ones.

use std::collections::BTreeMap;
use std::path::Path;

use andromeda_core::action::is_reserved_env_name;
use andromeda_core::{EnvPolicy, NetworkNeed};
use thiserror::Error;

/// Most variables an `Explicit` policy may add.
pub const MAX_EXPLICIT_VARS: usize = 64;
/// Largest value an `Explicit` policy may set.
pub const MAX_EXPLICIT_VALUE_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnvError {
    #[error("environment variable {0} is reserved for the executor")]
    Reserved(String),
    #[error("at most 64 explicit environment variables are allowed")]
    TooMany,
    #[error("environment variable {0} is longer than 32 KiB or contains NUL")]
    Value(String),
}

/// Proxy credentials for one execution (T06 §4.9.3).
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyUrl(pub String);

impl std::fmt::Debug for ProxyUrl {
    /// The password is never printed (#158 review).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown = match self.0.split_once('@') {
            Some((auth, host)) => match auth.rsplit_once(':') {
                Some((user, _)) => format!("{user}:***@{host}"),
                None => format!("***@{host}"),
            },
            None => self.0.clone(),
        };
        f.debug_tuple("ProxyUrl").field(&shown).finish()
    }
}

/// The inputs that do not come from the request.
pub struct EnvContext<'a> {
    /// The account's name (`USER`, `LOGNAME`).
    pub account: &'a str,
    /// The account's home (`/workspace/.home` for `agent`).
    pub home: &'a Path,
    pub exec_id: &'a str,
    pub control_socket: &'a Path,
    /// Profile `[env].set`, already validated.
    pub profile_env: &'a BTreeMap<String, String>,
    /// Present for `allowlist` and `full` when the proxy runs.
    pub proxy: Option<&'a ProxyUrl>,
}

fn minimal(ctx: &EnvContext<'_>) -> BTreeMap<String, String> {
    let home = ctx.home.display().to_string();
    let path = format!(
        "{home}/.local/bin:{home}/.npm-global/bin:{home}/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    );
    BTreeMap::from([
        ("PATH".to_owned(), path),
        ("HOME".to_owned(), home),
        ("USER".to_owned(), ctx.account.to_owned()),
        ("LOGNAME".to_owned(), ctx.account.to_owned()),
        ("SHELL".to_owned(), "/bin/bash".to_owned()),
        ("LANG".to_owned(), "C.UTF-8".to_owned()),
        ("TZ".to_owned(), "UTC".to_owned()),
        ("TERM".to_owned(), "dumb".to_owned()),
        ("TMPDIR".to_owned(), "/tmp".to_owned()),
    ])
}

/// Build the final environment.
///
/// # Errors
/// A caller-supplied variable is reserved, too large, or there are too many.
pub fn build(
    policy: &EnvPolicy,
    network: NetworkNeed,
    ctx: &EnvContext<'_>,
) -> Result<BTreeMap<String, String>, EnvError> {
    let mut env = minimal(ctx);
    if let EnvPolicy::Explicit { vars } = policy {
        if vars.len() > MAX_EXPLICIT_VARS {
            return Err(EnvError::TooMany);
        }
        for (name, value) in vars {
            if is_reserved_env_name(name) {
                return Err(EnvError::Reserved(name.clone()));
            }
            if value.len() > MAX_EXPLICIT_VALUE_BYTES || value.contains('\0') {
                return Err(EnvError::Value(name.clone()));
            }
            env.insert(name.clone(), value.clone());
        }
    }
    for (name, value) in ctx.profile_env {
        if is_reserved_env_name(name) {
            return Err(EnvError::Reserved(name.clone()));
        }
        env.insert(name.clone(), value.clone());
    }
    env.insert("ANDROMEDA_EXEC_ID".into(), ctx.exec_id.to_owned());
    env.insert(
        "ANDROMEDA_SOCKET".into(),
        ctx.control_socket.display().to_string(),
    );
    let no_proxy = "localhost,127.0.0.1,::1".to_owned();
    env.insert("NO_PROXY".into(), no_proxy.clone());
    env.insert("no_proxy".into(), no_proxy);
    if let (NetworkNeed::Allowlist | NetworkNeed::Full, Some(ProxyUrl(url))) = (network, ctx.proxy)
    {
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            env.insert(name.into(), url.clone());
        }
    }
    Ok(env)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn ctx<'a>(
        profile_env: &'a BTreeMap<String, String>,
        proxy: Option<&'a ProxyUrl>,
    ) -> EnvContext<'a> {
        EnvContext {
            account: "agent",
            home: Path::new("/workspace/.home"),
            exec_id: "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10",
            control_socket: Path::new("/run/x/andromedad.sock"),
            profile_env,
            proxy,
        }
    }

    #[test]
    fn the_minimal_environment_is_fixed() {
        let none = BTreeMap::new();
        let env = build(&EnvPolicy::Minimal, NetworkNeed::None, &ctx(&none, None)).unwrap();
        assert_eq!(
            env.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "ANDROMEDA_EXEC_ID",
                "ANDROMEDA_SOCKET",
                "HOME",
                "LANG",
                "LOGNAME",
                "NO_PROXY",
                "PATH",
                "SHELL",
                "TERM",
                "TMPDIR",
                "TZ",
                "USER",
                "no_proxy"
            ]
        );
        assert!(env["PATH"].starts_with("/workspace/.home/.local/bin:"));
        assert!(env["PATH"].ends_with(":/usr/bin:/sbin:/bin"));
        assert_eq!(
            PathBuf::from(&env["ANDROMEDA_SOCKET"]),
            PathBuf::from("/run/x/andromedad.sock")
        );
    }

    #[test]
    fn explicit_and_profile_variables_are_added_but_never_reserved_ones() {
        let profile = BTreeMap::from([("RUST_LOG".to_owned(), "info".to_owned())]);
        let vars = BTreeMap::from([("LANG".to_owned(), "de_DE.UTF-8".to_owned())]);
        let env = build(
            &EnvPolicy::Explicit { vars },
            NetworkNeed::None,
            &ctx(&profile, None),
        )
        .unwrap();
        assert_eq!(
            (env["LANG"].as_str(), env["RUST_LOG"].as_str()),
            ("de_DE.UTF-8", "info")
        );
        // EnvPolicy's own decoder rejects reserved names; build() checks again
        // for directly constructed policies.
        for reserved in [
            "HTTPS_PROXY",
            "https_proxy",
            "ANDROMEDA_SOCKET",
            "andromeda_x",
            "LD_PRELOAD",
            "PATH",
            "HOME",
            "LISA_HOME",
        ] {
            let vars = BTreeMap::from([(reserved.to_owned(), "x".to_owned())]);
            assert_eq!(
                build(
                    &EnvPolicy::Explicit { vars },
                    NetworkNeed::None,
                    &ctx(&BTreeMap::new(), None)
                ),
                Err(EnvError::Reserved(reserved.to_owned())),
                "{reserved}"
            );
        }
        let many = (0..65).map(|i| (format!("V{i}"), String::new())).collect();
        assert_eq!(
            build(
                &EnvPolicy::Explicit { vars: many },
                NetworkNeed::None,
                &ctx(&BTreeMap::new(), None)
            ),
            Err(EnvError::TooMany)
        );
        let big = BTreeMap::from([("BIG".to_owned(), "x".repeat(32 * 1024 + 1))]);
        assert!(
            build(
                &EnvPolicy::Explicit { vars: big },
                NetworkNeed::None,
                &ctx(&BTreeMap::new(), None)
            )
            .is_err()
        );
    }

    #[test]
    fn proxy_variables_only_for_proxied_needs() {
        let proxy = ProxyUrl("http://exec-x:secret@127.0.0.1:7780".into());
        for (need, present) in [
            (NetworkNeed::None, false),
            (NetworkNeed::GatewayOnly, false),
            (NetworkNeed::Allowlist, true),
            (NetworkNeed::Full, true),
        ] {
            let env = build(
                &EnvPolicy::Minimal,
                need,
                &ctx(&BTreeMap::new(), Some(&proxy)),
            )
            .unwrap();
            assert_eq!(
                env.contains_key("HTTPS_PROXY") && env.contains_key("http_proxy"),
                present,
                "{need:?}"
            );
        }
        let env = build(
            &EnvPolicy::Minimal,
            NetworkNeed::Full,
            &ctx(&BTreeMap::new(), None),
        )
        .unwrap();
        assert!(!env.contains_key("HTTPS_PROXY"));
    }
}
