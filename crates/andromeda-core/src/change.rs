//! Typed classification attached to a harness change. The capability store
//! supplies the authoritative classification when a proposal is evaluated.

use crate::SecretName;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ring {
    Ring0,
    Ring1,
    Ring2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeDirection {
    Tighten,
    Loosen,
    Neutral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    Tool,
    Skill,
    Agent,
    Hook,
    Memory,
    Schedule,
    Channel,
    UiPanel,
    Service,
    Package,
    ModelProvider,
    ModelRoute,
    PolicyRule,
    HarnessParam,
    LisaConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeClassification {
    pub ring: Ring,
    pub direction: ChangeDirection,
    pub kinds: BTreeSet<HarnessKind>,
    pub executable: bool,
    pub adds_egress: Vec<String>,
    pub adds_secret_refs: Vec<SecretName>,
    pub packages: Vec<String>,
}
