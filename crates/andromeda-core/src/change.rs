//! Typed classification attached to a harness change. The capability store
//! supplies the authoritative classification when a proposal is evaluated.

use crate::SecretName;
use crate::action::{check_host, valid_package};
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

impl Ring {
    /// The more inner of two rings. The derived order has no security meaning.
    #[must_use]
    pub const fn innermost(a: Self, b: Self) -> Self {
        match (a, b) {
            (Self::Ring0, _) | (_, Self::Ring0) => Self::Ring0,
            (Self::Ring1, _) | (_, Self::Ring1) => Self::Ring1,
            (Self::Ring2, Self::Ring2) => Self::Ring2,
        }
    }
}

impl ChangeDirection {
    /// Combine the directions of two operations: any loosening makes the
    /// whole change a loosening, otherwise any tightening a tightening.
    #[must_use]
    pub const fn combine(a: Self, b: Self) -> Self {
        match (a, b) {
            (Self::Loosen, _) | (_, Self::Loosen) => Self::Loosen,
            (Self::Tighten, _) | (_, Self::Tighten) => Self::Tighten,
            (Self::Neutral, Self::Neutral) => Self::Neutral,
        }
    }
}

impl HarnessKind {
    /// The ring of a capability kind (02 §3, T08 §4.2). Ring 0 content has no kind.
    #[must_use]
    pub const fn ring(self) -> Ring {
        match self {
            Self::HarnessParam | Self::ModelProvider | Self::ModelRoute | Self::PolicyRule => {
                Ring::Ring1
            }
            Self::Tool
            | Self::Skill
            | Self::Agent
            | Self::Hook
            | Self::Memory
            | Self::Schedule
            | Self::Channel
            | Self::UiPanel
            | Self::Service
            | Self::Package
            | Self::LisaConfig => Ring::Ring2,
        }
    }
}

/// Why a classification is not self-consistent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidClassification {
    #[error("a change touches at least one capability kind")]
    NoKinds,
    #[error("the ring is not the innermost ring of the kinds")]
    Ring,
    #[error("packages are listed without the package kind")]
    Packages,
    #[error("an added egress target is not a host name or suffix")]
    Egress,
}

impl ChangeClassification {
    /// Self-consistency: the ring is the innermost ring of the kinds (Ring 0
    /// is accepted as is and refused by policy), listed packages belong to a
    /// package change and are valid names, and every added egress target is
    /// a host or a `.suffix`. The capability store computes classifications;
    /// this guards the shape any producer can send.
    ///
    /// # Errors
    /// The first inconsistency.
    pub fn validate(&self) -> Result<(), InvalidClassification> {
        if self.kinds.is_empty() {
            return Err(InvalidClassification::NoKinds);
        }
        if self.ring != Ring::Ring0 {
            let innermost = self
                .kinds
                .iter()
                .fold(Ring::Ring2, |ring, kind| Ring::innermost(ring, kind.ring()));
            if innermost != self.ring {
                return Err(InvalidClassification::Ring);
            }
        }
        if !self.packages.is_empty()
            && (!self.kinds.contains(&HarnessKind::Package)
                || !self.packages.iter().all(|p| valid_package(p)))
        {
            return Err(InvalidClassification::Packages);
        }
        if self.adds_egress.iter().any(|host| {
            let bare = host.strip_prefix('.').unwrap_or(host);
            bare.is_empty() || check_host(bare).is_err()
        }) {
            return Err(InvalidClassification::Egress);
        }
        Ok(())
    }
}
