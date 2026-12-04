//! Version-aware JSON plan interchange. The v1 daemon continues to use `v1::ActionPlan`.

use std::net::Ipv6Addr;

use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::value::RawValue;
use thiserror::Error;

use crate::{
    Action, ActionId, ActionKind, ActionSpec, Intent, InvalidAction, PlanValidationError,
    RecoverySemantics, RiskLevel, TaskId, encoding::object, v1,
};

/// A plan keeps its original wire representation until the caller explicitly upgrades it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ActionPlan {
    V1(v1::ActionPlan),
    V2(ActionPlanV2),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActionPlanV2 {
    schema_version: u32,
    pub task_id: TaskId,
    pub intent: Intent,
    pub actions: Vec<ActionSpecV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActionSpecV2 {
    pub id: ActionId,
    pub name: String,
    pub action: Action,
    pub depends_on: Vec<ActionId>,
    pub risk: RiskLevel,
    pub recovery: RecoverySemantics,
}

impl<'de> Deserialize<'de> for ActionSpecV2 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(remote = "ActionSpecV2", deny_unknown_fields)]
        struct Fields {
            id: ActionId,
            name: String,
            action: Action,
            #[serde(default)]
            depends_on: Vec<ActionId>,
            #[serde(deserialize_with = "scalar")]
            risk: RiskLevel,
            #[serde(deserialize_with = "scalar")]
            recovery: RecoverySemantics,
        }
        // The outer object and its two legacy enums have strict v2 shapes.
        #[derive(Deserialize)]
        #[serde(transparent)]
        struct Object(#[serde(with = "Fields")] ActionSpecV2);
        let Object(step) = object(deserializer)?;
        step.validate().map_err(de::Error::custom)?;
        Ok(step)
    }
}

fn scalar<'de, D: Deserializer<'de>, T: de::DeserializeOwned>(de: D) -> Result<T, D::Error> {
    use serde::de::IntoDeserializer;
    T::deserialize(String::deserialize(de)?.into_deserializer())
}

#[derive(Debug, Error)]
pub enum PlanUpgradeError {
    #[error("unsupported action plan schema {0}")]
    Schema(u32),
    #[error("action {id}: unsupported v1 argument {key:?}")]
    Argument { id: ActionId, key: String },
    #[error("action {id}: {reason}")]
    Target { id: ActionId, reason: &'static str },
    #[error("action {id}: {source}")]
    Action { id: ActionId, source: InvalidAction },
    #[error("action {0}: declared risk does not permit the action")]
    Risk(ActionId),
    #[error(transparent)]
    Dependencies(#[from] PlanValidationError),
}

// Decode the version before interpreting the actions. Keeping their original JSON
// preserves duplicate keys for the typed decoder, even when actions precede the version.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanFields {
    schema_version: u32,
    task_id: TaskId,
    intent: Intent,
    actions: Box<RawValue>,
}

impl<'de> Deserialize<'de> for ActionPlan {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let plan: PlanFields = object(deserializer)?;
        match plan.schema_version {
            v1::ActionPlan::CURRENT_SCHEMA_VERSION => Ok(Self::V1(v1::ActionPlan {
                schema_version: plan.schema_version,
                task_id: plan.task_id,
                intent: plan.intent,
                actions: serde_json::from_str(plan.actions.get()).map_err(de::Error::custom)?,
            })),
            ActionPlanV2::SCHEMA_VERSION => plan.decode_v2().map(Self::V2),
            other => Err(de::Error::custom(PlanUpgradeError::Schema(other))),
        }
    }
}

impl PlanFields {
    fn decode_v2<E: de::Error>(self) -> Result<ActionPlanV2, E> {
        if self.schema_version != ActionPlanV2::SCHEMA_VERSION {
            return Err(E::custom(PlanUpgradeError::Schema(self.schema_version)));
        }
        let steps = serde_json::from_str(self.actions.get()).map_err(E::custom)?;
        ActionPlanV2::for_task(self.task_id, self.intent, steps).map_err(E::custom)
    }
}

impl<'de> Deserialize<'de> for ActionPlanV2 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let plan: PlanFields = object(deserializer)?;
        plan.decode_v2()
    }
}

impl ActionSpecV2 {
    /// # Errors
    /// Reject an invalid typed action or risk below its floor.
    pub fn validate(&self) -> Result<(), PlanUpgradeError> {
        self.action
            .validate()
            .map_err(|source| PlanUpgradeError::Action {
                id: self.id,
                source,
            })?;
        if self
            .action
            .minimum_risk()
            .is_some_and(|floor| self.risk >= floor)
        {
            Ok(())
        } else {
            Err(PlanUpgradeError::Risk(self.id))
        }
    }
}

impl ActionPlanV2 {
    pub const SCHEMA_VERSION: u32 = 2;

    /// # Errors
    /// Reject invalid actions, risk declarations or dependency graphs.
    pub fn for_task(
        task_id: TaskId,
        intent: Intent,
        actions: Vec<ActionSpecV2>,
    ) -> Result<Self, PlanUpgradeError> {
        let plan = Self {
            schema_version: Self::SCHEMA_VERSION,
            task_id,
            intent,
            actions,
        };
        plan.validate()?;
        Ok(plan)
    }

    /// # Errors
    /// Returns the first invalid action, risk declaration or dependency in the plan.
    pub fn validate(&self) -> Result<(), PlanUpgradeError> {
        for action in &self.actions {
            action.validate()?;
        }
        v1::validate_dependencies(self.actions.iter().map(|a| (a.id, a.depends_on.as_slice())))?;
        Ok(())
    }
}

impl TryFrom<&v1::ActionPlan> for ActionPlanV2 {
    type Error = PlanUpgradeError;

    fn try_from(plan: &v1::ActionPlan) -> Result<Self, Self::Error> {
        if plan.schema_version != v1::ActionPlan::CURRENT_SCHEMA_VERSION {
            return Err(PlanUpgradeError::Schema(plan.schema_version));
        }
        let actions = plan
            .actions
            .iter()
            .map(|step| {
                Ok(ActionSpecV2 {
                    id: step.id,
                    name: step.name.clone(),
                    action: Action::try_from(step)?,
                    depends_on: step.depends_on.clone(),
                    risk: step.risk,
                    recovery: step.recovery,
                })
            })
            .collect::<Result<_, PlanUpgradeError>>()?;
        Self::for_task(plan.task_id, plan.intent.clone(), actions)
    }
}

fn network_target(target: &str) -> Option<(String, Option<u16>)> {
    let target = target.trim();
    let (host, port) = if let Some(bracketed) = target.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']')?;
        host.parse::<Ipv6Addr>().ok()?;
        (
            host,
            if suffix.is_empty() {
                None
            } else {
                Some(suffix.strip_prefix(':')?)
            },
        )
    } else if let Some((host, port)) = target.split_once(':') {
        (host, Some(port))
    } else {
        (target, None)
    };
    let port = match port {
        Some(value) if !value.is_empty() && value.bytes().all(|c| c.is_ascii_digit()) => {
            Some(value.parse::<u16>().ok()?)
        }
        Some(_) => return None,
        None => None,
    };
    Some((host.to_owned(), port))
}

impl TryFrom<&ActionSpec> for Action {
    type Error = PlanUpgradeError;

    fn try_from(step: &ActionSpec) -> Result<Self, Self::Error> {
        let id = step.id;
        if let Some(key) = step.arguments.keys().find(|key| {
            step.kind != ActionKind::MoveFile
                || key.as_str() != ActionSpec::MOVE_DESTINATION_ARGUMENT
        }) {
            return Err(PlanUpgradeError::Argument {
                id,
                key: key.clone(),
            });
        }
        let target = step.target.as_str();
        let invalid = |reason| PlanUpgradeError::Target { id, reason };
        let action = match step.kind {
            ActionKind::Reason if target.is_empty() => Self::Reason,
            ActionKind::Reason => return Err(invalid("v2 reason has no target")),
            ActionKind::Inspect => Self::Inspect {
                path: target.into(),
            },
            ActionKind::ReadFile => Self::ReadFile {
                path: target.into(),
            },
            ActionKind::WriteFile => Self::WriteFile {
                path: target.into(),
            },
            ActionKind::CreateDirectory => Self::CreateDirectory {
                path: target.into(),
            },
            ActionKind::DeleteFile => Self::DeleteFile {
                path: target.into(),
            },
            ActionKind::ParseUntrustedContent => Self::ParseUntrustedContent {
                path: target.into(),
            },
            ActionKind::MoveFile => {
                let destination = step
                    .arguments
                    .get(ActionSpec::MOVE_DESTINATION_ARGUMENT)
                    .ok_or_else(|| invalid("move_file needs an explicit destination"))?;
                Self::MoveFile {
                    source: target.into(),
                    destination: destination.into(),
                }
            }
            ActionKind::NetworkRequest => {
                let (host, port) = network_target(target)
                    .ok_or_else(|| invalid("invalid or ambiguous v1 host and port"))?;
                Self::NetworkRequest { host, port }
            }
            ActionKind::SystemChange if !target.is_empty() => Self::SystemChange {
                key: target.to_owned(),
            },
            ActionKind::SystemChange => return Err(invalid("system_change needs a setting key")),
            ActionKind::ExternalCall => {
                let (service, operation) = target
                    .split_once(':')
                    .filter(|(s, op)| !s.is_empty() && !op.is_empty())
                    .ok_or_else(|| invalid("external_call needs service:operation"))?;
                Self::ExternalCall {
                    service: service.into(),
                    operation: operation.into(),
                }
            }
        };
        action
            .validate()
            .map_err(|source| PlanUpgradeError::Action { id, source })?;
        Ok(action)
    }
}
