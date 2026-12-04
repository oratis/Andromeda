//! Authenticated v2 principal classes and their audit representation.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The authenticated role. Failure to identify a peer is an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", try_from = "String")]
pub enum Principal {
    Operator,
    Host,
    Harness,
    Tool,
    Kernel,
    Viewer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("unknown principal")]
pub struct UnknownPrincipal;

impl std::str::FromStr for Principal {
    type Err = UnknownPrincipal;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "operator" => Ok(Self::Operator),
            "host" => Ok(Self::Host),
            "harness" => Ok(Self::Harness),
            "tool" => Ok(Self::Tool),
            "kernel" => Ok(Self::Kernel),
            "viewer" => Ok(Self::Viewer),
            _ => Err(UnknownPrincipal),
        }
    }
}

impl TryFrom<String> for Principal {
    type Error = UnknownPrincipal;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Peer identity recorded after the server has authenticated the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalInfo {
    pub principal: Principal,
    pub uid: Option<u32>,
}
