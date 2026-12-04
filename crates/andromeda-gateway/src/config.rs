//! The `[secrets]` and `[gateway]` sections of the deployment configuration.
//!
//! `andromedad` owns the deployment file `andromedad.toml` (T04 §4.2): it parses the
//! file, checks owner and mode, and embeds the two section types defined here.
//! The keys and their defaults are defined by T05 §5, and only here, so the
//! daemon and the gateway cannot disagree about them. The configuration is
//! Ring 0: it ships with the image and is never part of a generation.
//!
//! Every key has a default, so an absent section is the documented default
//! rather than an error; an unknown key is rejected, so a typo cannot silently
//! fall back to a default. Values are validated by [`GatewayConfig::validate`]
//! and [`GatewayDeploy::new`], whose messages are written for the operator who
//! has to fix the file.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

/// Where secret values are kept (T05 §4.2.2).
///
/// The backend is chosen by the deployment configuration only; a conversation
/// cannot change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// `kernel/secrets/` on the state volume (Linux, FreeBSD, macOS guest fallback).
    #[default]
    File,
    /// In memory only, injected by the macOS host app (T14, M3).
    Host,
    /// Encrypted with an Android Keystore key (T16, M4).
    AndroidKeystore,
}

impl BackendKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Host => "host",
            Self::AndroidKeystore => "android_keystore",
        }
    }
}

/// `[secrets]` (T05 §5).
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsConfig {
    pub backend: BackendKind,
    /// Directory of mounted secret files imported at startup (T05 §4.2.2).
    /// The empty string in the file means "do not import".
    #[serde(deserialize_with = "optional_absolute_path")]
    pub import_dir: Option<PathBuf>,
}

/// `[gateway]` (T05 §5).
///
/// The defaults are the design values of T05 §4.13 for a 2-core, 6 GB machine.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GatewayConfig {
    /// Accepted connections on the gateway listener (G1).
    pub max_connections: u32,
    /// Requests in flight to all upstreams together (G13).
    pub max_upstream_concurrency: u32,
    /// Largest accepted request body (G6).
    pub request_body_bytes: u64,
    /// Request bodies held in memory by all requests together (G6).
    pub body_memory_bytes: u64,
    /// How long a request may wait for an upstream permit (G13).
    pub queue_timeout_seconds: u64,
    /// TCP connect plus TLS handshake (T05 §4.6.6).
    pub connect_timeout_seconds: u64,
    /// Request sent to first response byte.
    pub first_byte_timeout_seconds: u64,
    /// Longest gap between two chunks of a streamed response.
    pub idle_timeout_seconds: u64,
    /// Whole request, including a streamed response.
    pub total_timeout_seconds: u64,
    /// Refuse model requests without session attribution (T05 §4.7). Turned
    /// on once LISA's upstream change L8 has landed.
    pub require_session: bool,
    /// PEM bundle used instead of the system roots (test upstreams, corporate
    /// roots). The empty string in the file means "system roots".
    #[serde(deserialize_with = "optional_absolute_path")]
    pub ca_bundle: Option<PathBuf>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            max_connections: 64,
            max_upstream_concurrency: 16,
            request_body_bytes: 16 * 1024 * 1024,
            body_memory_bytes: 48 * 1024 * 1024,
            queue_timeout_seconds: 30,
            connect_timeout_seconds: 10,
            first_byte_timeout_seconds: 300,
            idle_timeout_seconds: 120,
            total_timeout_seconds: 1800,
            require_session: false,
            ca_bundle: None,
        }
    }
}

/// A deployment value the gateway cannot run with.
///
/// Each message names the key in `andromedad.toml` and what a valid value is.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("[gateway] {key} is 0; it must be at least 1")]
    Zero { key: &'static str },
    #[error(
        "[gateway] request_body_bytes ({request}) is larger than body_memory_bytes ({memory}); \
         a single request of the allowed size could never be admitted. Raise body_memory_bytes \
         or lower request_body_bytes"
    )]
    BodyLargerThanMemory { request: u64, memory: u64 },
    #[error(
        "[gateway] {key} ({value} s) is longer than total_timeout_seconds ({total} s); the total \
         limit would always fire first. Lower {key} or raise total_timeout_seconds"
    )]
    LongerThanTotal {
        key: &'static str,
        value: u64,
        total: u64,
    },
    #[error("[listen] gateway = {value:?} is not a socket address; write it as \"127.0.0.1:7780\"")]
    ListenSyntax { value: String },
    #[error(
        "[listen] gateway = {address} is not a loopback address; the model gateway accepts only \
         local callers and must bind 127.0.0.1 or [::1]"
    )]
    ListenNotLoopback { address: SocketAddr },
    #[error(
        "[secrets] backend = \"{backend}\" is not available in this build; use \"file\" (the \
         host and android_keystore backends arrive with the macOS and Android ports)"
    )]
    BackendUnavailable { backend: &'static str },
}

impl GatewayConfig {
    /// Checks the relationships between the values.
    ///
    /// # Errors
    /// Returns the first violated rule: a zero count, size or timeout; a
    /// request body limit larger than the shared body memory; or a connect,
    /// first-byte or idle timeout longer than the total timeout.
    pub fn validate(&self) -> Result<(), ConfigError> {
        for (key, value) in [
            ("max_connections", u64::from(self.max_connections)),
            (
                "max_upstream_concurrency",
                u64::from(self.max_upstream_concurrency),
            ),
            ("request_body_bytes", self.request_body_bytes),
            ("body_memory_bytes", self.body_memory_bytes),
            ("queue_timeout_seconds", self.queue_timeout_seconds),
            ("connect_timeout_seconds", self.connect_timeout_seconds),
            (
                "first_byte_timeout_seconds",
                self.first_byte_timeout_seconds,
            ),
            ("idle_timeout_seconds", self.idle_timeout_seconds),
            ("total_timeout_seconds", self.total_timeout_seconds),
        ] {
            if value == 0 {
                return Err(ConfigError::Zero { key });
            }
        }
        if self.request_body_bytes > self.body_memory_bytes {
            return Err(ConfigError::BodyLargerThanMemory {
                request: self.request_body_bytes,
                memory: self.body_memory_bytes,
            });
        }
        for (key, value) in [
            ("connect_timeout_seconds", self.connect_timeout_seconds),
            (
                "first_byte_timeout_seconds",
                self.first_byte_timeout_seconds,
            ),
            ("idle_timeout_seconds", self.idle_timeout_seconds),
        ] {
            if value > self.total_timeout_seconds {
                return Err(ConfigError::LongerThanTotal {
                    key,
                    value,
                    total: self.total_timeout_seconds,
                });
            }
        }
        Ok(())
    }
}

/// Parses `[listen] gateway` and requires a loopback address.
///
/// The gateway has no operator override for a non-loopback bind: it authenticates
/// callers with a bearer token that is only meant to cross the loopback
/// interface (T05 §4.6.1, §4.14).
///
/// # Errors
/// Returns [`ConfigError::ListenSyntax`] for anything that is not an
/// `address:port` pair and [`ConfigError::ListenNotLoopback`] for any address
/// outside `127.0.0.0/8`, `::1` and their IPv4-mapped forms.
pub fn gateway_listen_addr(value: &str) -> Result<SocketAddr, ConfigError> {
    let address: SocketAddr = value.parse().map_err(|_| ConfigError::ListenSyntax {
        value: value.to_owned(),
    })?;
    if address.ip().to_canonical().is_loopback() {
        Ok(address)
    } else {
        Err(ConfigError::ListenNotLoopback { address })
    }
}

/// Everything the gateway needs from the deployment configuration.
///
/// Only constructible through [`GatewayDeploy::new`], so a gateway can never
/// be started on a non-loopback address or with inconsistent limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayDeploy {
    listen: SocketAddr,
    secrets: SecretsConfig,
    gateway: GatewayConfig,
}

impl GatewayDeploy {
    /// Combines `[listen] gateway`, `[secrets]` and `[gateway]`.
    ///
    /// # Errors
    /// Returns a [`ConfigError`] when the listen address is not loopback, the
    /// limits are inconsistent, or the secrets backend is not built for this
    /// platform yet (only `file` exists until T05-17/T05-18).
    pub fn new(
        listen: &str,
        secrets: SecretsConfig,
        gateway: GatewayConfig,
    ) -> Result<Self, ConfigError> {
        let listen = gateway_listen_addr(listen)?;
        gateway.validate()?;
        if secrets.backend != BackendKind::File {
            return Err(ConfigError::BackendUnavailable {
                backend: secrets.backend.as_str(),
            });
        }
        Ok(Self {
            listen,
            secrets,
            gateway,
        })
    }

    #[must_use]
    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    #[must_use]
    pub fn secrets(&self) -> &SecretsConfig {
        &self.secrets
    }

    #[must_use]
    pub fn gateway(&self) -> &GatewayConfig {
        &self.gateway
    }
}

/// `""` → `None`; anything else must be an absolute path without NUL or `..`.
fn optional_absolute_path<'de, D>(deserializer: D) -> Result<Option<PathBuf>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value.is_empty() {
        return Ok(None);
    }
    let path = PathBuf::from(&value);
    if !path.is_absolute()
        || value.contains('\0')
        || path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(serde::de::Error::custom(format!(
            "{value:?} must be an absolute path without \"..\", or \"\" for none"
        )));
    }
    Ok(Some(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mirrors how `andromedad` embeds the two sections (T04 §4.2).
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Deployment {
        #[serde(default)]
        secrets: SecretsConfig,
        #[serde(default)]
        gateway: GatewayConfig,
    }

    fn parse(text: &str) -> Result<Deployment, toml::de::Error> {
        toml::from_str(text)
    }

    /// The literal sections of T05 §5, which are also the defaults.
    const DOCUMENTED: &str = r#"
[secrets]
backend = "file"                    # file | host | android_keystore
import_dir = ""                     # 留空 = 不导入

[gateway]
max_connections = 64
max_upstream_concurrency = 16
request_body_bytes = 16777216
body_memory_bytes = 50331648
queue_timeout_seconds = 30
connect_timeout_seconds = 10
first_byte_timeout_seconds = 300
idle_timeout_seconds = 120
total_timeout_seconds = 1800
require_session = false             # L8 落地后打开
ca_bundle = ""                      # 留空 = 系统根
"#;

    #[test]
    fn the_documented_sections_are_the_defaults() {
        let parsed = parse(DOCUMENTED).expect("documented sections parse");
        assert_eq!(parsed.secrets, SecretsConfig::default());
        assert_eq!(parsed.gateway, GatewayConfig::default());
        GatewayConfig::default()
            .validate()
            .expect("defaults are valid");
    }

    #[test]
    fn absent_sections_and_keys_take_the_defaults() {
        let parsed = parse("").expect("empty file parses");
        assert_eq!(parsed.secrets, SecretsConfig::default());
        assert_eq!(parsed.gateway, GatewayConfig::default());

        let parsed = parse("[gateway]\nmax_connections = 8\n").expect("partial section");
        assert_eq!(parsed.gateway.max_connections, 8);
        assert_eq!(parsed.gateway.total_timeout_seconds, 1800);
    }

    #[test]
    fn unknown_keys_are_rejected_rather_than_ignored() {
        for text in [
            "[gateway]\nmax_conections = 8\n",
            "[secrets]\nbackend = \"file\"\nimport = \"/run/secrets\"\n",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn backends_parse_by_their_wire_names() {
        for (name, kind) in [
            ("file", BackendKind::File),
            ("host", BackendKind::Host),
            ("android_keystore", BackendKind::AndroidKeystore),
        ] {
            let parsed = parse(&format!("[secrets]\nbackend = \"{name}\"\n")).expect(name);
            assert_eq!(parsed.secrets.backend, kind);
            assert_eq!(kind.as_str(), name);
        }
        assert!(parse("[secrets]\nbackend = \"env\"\n").is_err());
    }

    #[test]
    fn optional_paths_are_absolute_or_empty() {
        let parsed = parse(
            "[secrets]\nimport_dir = \"/run/secrets/andromeda\"\n[gateway]\nca_bundle = \"/etc/ssl/test.pem\"\n",
        )
        .expect("absolute paths");
        assert_eq!(
            parsed.secrets.import_dir,
            Some(PathBuf::from("/run/secrets/andromeda"))
        );
        assert_eq!(
            parsed.gateway.ca_bundle,
            Some(PathBuf::from("/etc/ssl/test.pem"))
        );
        for bad in ["relative/dir", "/run/../etc", "./x"] {
            let text = format!("[secrets]\nimport_dir = {bad:?}\n");
            assert!(parse(&text).is_err(), "{bad}");
            let text = format!("[gateway]\nca_bundle = {bad:?}\n");
            assert!(parse(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn zero_limits_are_rejected_by_name() {
        let mut config = GatewayConfig {
            max_upstream_concurrency: 0,
            ..GatewayConfig::default()
        };
        assert_eq!(
            config.validate(),
            Err(ConfigError::Zero {
                key: "max_upstream_concurrency"
            })
        );
        config.max_upstream_concurrency = 1;
        config.idle_timeout_seconds = 0;
        assert_eq!(
            config.validate(),
            Err(ConfigError::Zero {
                key: "idle_timeout_seconds"
            })
        );
    }

    #[test]
    fn inconsistent_limits_are_rejected() {
        let config = GatewayConfig {
            request_body_bytes: 2,
            body_memory_bytes: 1,
            ..GatewayConfig::default()
        };
        assert!(matches!(
            config.validate(),
            Err(ConfigError::BodyLargerThanMemory { .. })
        ));

        let config = GatewayConfig {
            first_byte_timeout_seconds: 1801,
            ..GatewayConfig::default()
        };
        let error = config.validate().unwrap_err();
        assert!(matches!(
            error,
            ConfigError::LongerThanTotal {
                key: "first_byte_timeout_seconds",
                ..
            }
        ));
        assert!(error.to_string().contains("first_byte_timeout_seconds"));
    }

    #[test]
    fn the_listener_must_be_loopback() {
        for ok in [
            "127.0.0.1:7780",
            "127.1.2.3:7780",
            "[::1]:7780",
            "[::ffff:127.0.0.1]:7780",
        ] {
            gateway_listen_addr(ok).unwrap_or_else(|error| panic!("{ok}: {error}"));
        }
        for bad in [
            "0.0.0.0:7780",
            "[::]:7780",
            "10.0.0.5:7780",
            "[::ffff:10.0.0.5]:7780",
        ] {
            assert!(
                matches!(
                    gateway_listen_addr(bad),
                    Err(ConfigError::ListenNotLoopback { .. })
                ),
                "{bad}"
            );
        }
        for bad in ["localhost:7780", "127.0.0.1", "", "127.0.0.1:port"] {
            assert!(
                matches!(
                    gateway_listen_addr(bad),
                    Err(ConfigError::ListenSyntax { .. })
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_deployment_is_only_built_from_valid_parts() {
        let deploy = GatewayDeploy::new(
            "127.0.0.1:7780",
            SecretsConfig::default(),
            GatewayConfig::default(),
        )
        .expect("default deployment");
        assert_eq!(deploy.listen().port(), 7780);
        assert_eq!(deploy.secrets().backend, BackendKind::File);
        assert_eq!(deploy.gateway().max_connections, 64);

        assert!(
            GatewayDeploy::new(
                "0.0.0.0:7780",
                SecretsConfig::default(),
                GatewayConfig::default()
            )
            .is_err()
        );
        assert!(
            GatewayDeploy::new(
                "127.0.0.1:7780",
                SecretsConfig::default(),
                GatewayConfig {
                    max_connections: 0,
                    ..GatewayConfig::default()
                }
            )
            .is_err()
        );
        for backend in [BackendKind::Host, BackendKind::AndroidKeystore] {
            assert_eq!(
                GatewayDeploy::new(
                    "127.0.0.1:7780",
                    SecretsConfig {
                        backend,
                        import_dir: None
                    },
                    GatewayConfig::default()
                ),
                Err(ConfigError::BackendUnavailable {
                    backend: backend.as_str()
                })
            );
        }
    }
}
