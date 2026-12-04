//! Executor-reported isolation and its interpretation in the machine's posture.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize, de::IntoDeserializer};

use crate::{IsolationLevel, Posture, PostureKind, encoding};

encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MachineBoundary {
        Container => "container",
        Vm => "vm",
        Jail => "jail",
        AppSandbox => "app_sandbox",
        None => "none",
        Unknown => "unknown",
    }
}

// The wire variants for unit features are empty objects after removing their
// tag. This lets Serde reject unexpected fields on every variant.
macro_rules! sandbox_features {
    ($( $variant:ident $( { $field:ident: $typ:ty } )? ),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
        #[serde(tag = "feature", rename_all = "snake_case")]
        pub enum SandboxFeature {
            $( $variant $( { $field: $typ } )? ),+
        }

        impl<'de> Deserialize<'de> for SandboxFeature {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                #[derive(Deserialize)]
                #[serde(remote = "SandboxFeature", tag = "feature", rename_all = "snake_case", deny_unknown_fields)]
                enum Wire {
                    $( $variant { $( $field: $typ )? } ),+
                }
                Wire::deserialize(deserializer)
            }
        }
    };
}
sandbox_features! {
    UidSeparation, NoNewPrivs, Rlimits, CgroupLimits, Landlock { abi: u8 },
    Seccomp, UserNamespace, MountNamespace, NetworkNamespace,
    Jail, Capsicum, Rctl, PersonalDataHidden
}

fn deserialize_level<'de, D: Deserializer<'de>>(de: D) -> Result<IsolationLevel, D::Error> {
    // V1 accepts an externally tagged enum. A v2 level is always a scalar string.
    IsolationLevel::deserialize(String::deserialize(de)?.into_deserializer())
}

encoding::wire_object! {
    /// The level, features and outer boundary actually provided for this invocation.
    pub struct IsolationAttestation {
        #[serde(deserialize_with = "deserialize_level")]
        pub level: IsolationLevel,
        pub features: BTreeSet<SandboxFeature>,
        pub boundary: MachineBoundary,
        pub backend: String,
    }
}

/// Test the requested level against the provided attestation and current machine posture.
#[must_use]
pub fn isolation_satisfied(
    required: IsolationLevel,
    provided: &IsolationAttestation,
    posture: &Posture,
) -> bool {
    provided.level.satisfies(required)
        || (required == IsolationLevel::MicroVm
            && provided.level == IsolationLevel::Sandbox
            && matches!(
                provided.boundary,
                MachineBoundary::Container | MachineBoundary::Vm | MachineBoundary::Jail
            )
            && (posture.kind == PostureKind::Disposable
                || provided
                    .features
                    .contains(&SandboxFeature::PersonalDataHidden)))
}
