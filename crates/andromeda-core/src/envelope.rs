//! Signed v2 session envelopes and their origin.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::encoding::contract;
use crate::{
    Budget, CapabilitySignature, EnvelopeId, GenerationId, Grant, ItemName, Principal, SessionId,
    TaskId,
};

crate::encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PermissionMode {
        ReadOnly => "read_only",
        AskMutating => "ask_mutating",
        Auto => "auto",
    }
}

impl PermissionMode {
    /// Combine independent permission mode restrictions.
    #[must_use]
    pub const fn stricter(self, other: Self) -> Self {
        use PermissionMode::{AskMutating, Auto, ReadOnly};
        match (self, other) {
            (ReadOnly, _) | (_, ReadOnly) => ReadOnly,
            (AskMutating, _) | (_, AskMutating) => AskMutating,
            (Auto, Auto) => Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "origin", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionOrigin {
    #[serde(deserialize_with = "crate::encoding::empty_variant")]
    Interactive,
    Channel {
        name: ItemName,
    },
    #[serde(deserialize_with = "crate::encoding::empty_variant")]
    Heartbeat,
    #[serde(deserialize_with = "task_origin")]
    Task {
        task: Option<TaskId>,
        external_ref: Option<String>,
    },
    Subagent {
        parent: SessionId,
    },
}

fn task_origin<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<(Option<TaskId>, Option<String>), D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire {
        task: Option<String>,
        external_ref: Option<String>,
    }
    let Wire { task, external_ref } = Wire::deserialize(d)?;
    let task = task
        .map(|text| {
            crate::ids::parse_uuid(&text).map_err(de::Error::custom)?;
            text.parse().map_err(de::Error::custom)
        })
        .transpose()?;
    validate_task_origin(task, external_ref.as_deref()).map_err(de::Error::custom)?;
    Ok((task, external_ref))
}

fn validate_task_origin(
    task: Option<TaskId>,
    external_ref: Option<&str>,
) -> Result<(), &'static str> {
    if task.is_none() && external_ref.is_none() {
        return Err("a task origin requires a task ID or external reference");
    }
    if let Some(task) = task {
        crate::ids::parse_uuid(&task.to_string()).map_err(|_| "invalid v2 task ID")?;
    }
    if external_ref.is_some_and(|s| s.is_empty() || s.chars().count() > 128) {
        return Err("a task external reference must have 1 to 128 characters");
    }
    Ok(())
}

contract! {
    /// Envelope issued by the trust kernel. Signature verification belongs to the issuer.
    Envelope {
        id: EnvelopeId,
        session: SessionId,
        issued_to: Principal,
        generation: GenerationId,
        mode: PermissionMode,
        origin: SessionOrigin,
        grants: Vec<Grant>,
        #[serde(deserialize_with = "crate::encoding::object")]
        budget: Budget,
        posture_digest: String,
        issued_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
        #[serde(deserialize_with = "crate::encoding::object")]
        signature: CapabilitySignature,
    }
}

impl Envelope {
    /// # Errors
    /// Rejects malformed envelope fields before signature or policy checks.
    pub fn validate_wire(&self) -> Result<(), &'static str> {
        if self.issued_to != Principal::Harness {
            return Err("envelopes must be issued to the harness");
        }
        if self.expires_at <= self.issued_at {
            return Err("envelope expires_at must follow issued_at");
        }
        if self.grants.len() > 256 {
            return Err("an envelope can hold at most 256 grants");
        }
        if !crate::encoding::is_sha256(&self.posture_digest) {
            return Err("invalid posture digest");
        }
        if let SessionOrigin::Task { task, external_ref } = &self.origin {
            validate_task_origin(*task, external_ref.as_deref())?;
        }
        Ok(())
    }
}
