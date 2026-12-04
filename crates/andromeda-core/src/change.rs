//! Typed classification attached to a harness change. The capability store
//! supplies the authoritative classification when a proposal is evaluated.

use crate::SecretName;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

crate::encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Ring {
        Ring0 => "ring0",
        Ring1 => "ring1",
        Ring2 => "ring2",
    }
}

crate::encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ChangeDirection {
        Tighten => "tighten",
        Loosen => "loosen",
        Neutral => "neutral",
    }
}

crate::encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum HarnessKind {
        Tool => "tool",
        Skill => "skill",
        Agent => "agent",
        Hook => "hook",
        Memory => "memory",
        Schedule => "schedule",
        Channel => "channel",
        UiPanel => "ui_panel",
        Service => "service",
        Package => "package",
        ModelProvider => "model_provider",
        ModelRoute => "model_route",
        PolicyRule => "policy_rule",
        HarnessParam => "harness_param",
        LisaConfig => "lisa_config",
    }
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
