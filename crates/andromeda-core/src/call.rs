//! Proposed calls, risk aggregation and authorization decisions for schema v2.

use std::path::PathBuf;

use serde::{Deserialize, Deserializer, de};
use thiserror::Error;

use crate::encoding::contract;
use crate::{
    Action, ApprovalId, CallId, ExecLimits, InvalidAction, ItemName, NetworkNeed, RiskLevel,
};

crate::encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Effect {
        Allow => "allow",
        Deny => "deny",
        Ask => "ask",
    }
}

contract! {
    CallRequest {
        call: CallId,
        tool: String,
        #[serde(deserialize_with = "crate::action::proposed_actions")]
        actions: Vec<Action>,
        summary: String,
        input_digest: String,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InvalidCall {
    #[error("a call requires 1 to 16 actions and at most one execute")]
    UnsupportedCallShape,
    #[error(transparent)]
    InvalidAction(#[from] InvalidAction),
}

impl CallRequest {
    /// # Errors
    /// Rejects invalid names, multiline or oversized summaries, and invalid digests.
    pub fn validate_wire(&self) -> Result<(), &'static str> {
        if self.tool.parse::<ItemName>().is_err() {
            return Err("invalid tool name");
        }
        if self.summary.chars().count() > 200
            || self
                .summary
                .contains(['\r', '\n', '\u{0085}', '\u{2028}', '\u{2029}'])
        {
            return Err("a summary must fit on one line of at most 200 characters");
        }
        if !crate::encoding::is_sha256(&self.input_digest) {
            return Err("invalid input digest");
        }
        Ok(())
    }

    /// Validate the proposed actions before a policy decision.
    ///
    /// # Errors
    /// Returns the shape error first, then the first action invariant violation.
    pub fn validate_actions(&self) -> Result<(), InvalidCall> {
        if !(1..=16).contains(&self.actions.len())
            || self
                .actions
                .iter()
                .filter(|a| matches!(a, Action::Execute { .. }))
                .count()
                > 1
        {
            return Err(InvalidCall::UnsupportedCallShape);
        }
        for action in &self.actions {
            action.validate()?;
        }
        Ok(())
    }

    /// The highest action risk. An invalid shape, invalid action or any Ring 0
    /// change leaves the entire call unrated.
    #[must_use]
    pub fn minimum_risk(&self) -> Option<RiskLevel> {
        self.validate_actions().ok()?;
        self.actions
            .iter()
            .try_fold(RiskLevel::L0Reasoning, |max, action| {
                action.minimum_risk().map(|risk| max.max(risk))
            })
    }
}

contract! {
    Reason {
        code: String,
        message: String,
    }
}

impl Reason {
    /// # Errors
    /// Returns an error when the decision provides no machine-readable reason code.
    pub fn validate_wire(&self) -> Result<(), &'static str> {
        if self.code.is_empty() {
            return Err("a reason requires a code");
        }
        Ok(())
    }
}

contract! {
    ExecConstraints {
        profile: String,
        #[serde(deserialize_with = "crate::encoding::object")]
        limits: ExecLimits,
        network: NetworkNeed,
        write_roots: Vec<PathBuf>,
    }
}

impl ExecConstraints {
    /// # Errors
    /// Reports an invalid execution profile or write root.
    pub fn validate_wire(&self) -> Result<(), &'static str> {
        if self.profile.is_empty() {
            return Err("an execution profile is required");
        }
        for root in &self.write_roots {
            crate::action::check_path(root).map_err(|_| "invalid execution write root")?;
        }
        Ok(())
    }
}

fn risk_or_null<'de, D: Deserializer<'de>>(d: D) -> Result<Option<RiskLevel>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(|text| RiskLevel::deserialize(de::value::StringDeserializer::new(text)))
        .transpose()
}

contract! {
    Decision {
        call: CallId,
        effect: Effect,
        #[serde(deserialize_with = "risk_or_null")]
        risk: Option<RiskLevel>,
        reasons: Vec<Reason>,
        approval: Option<ApprovalId>,
        constraints: Option<ExecConstraints>,
        audit_seq: u64,
    }
}

impl Reason {
    // T02 §4.7 reaches these outcomes before rating, or cannot rate the
    // action at all. Read-only mode has a separate check on *both* sides
    // of the rating step, so its code alone does not imply a rating.
    fn requires_unrated_denial(&self) -> bool {
        matches!(
            self.code.as_str(),
            "stopped"
                | "principal_mismatch"
                | "envelope_expired"
                | "envelope_stale"
                | "session_closed"
                | "unsupported_call_shape"
                | "invalid_action"
                | "ring0_immutable"
        )
    }
}

impl Decision {
    /// # Errors
    /// Rejects inconsistent effects, ratings, approvals, constraints or audit sequence.
    pub fn validate_wire(&self) -> Result<(), &'static str> {
        if self.audit_seq == 0 {
            return Err("audit sequence must start at one");
        }
        if self.effect != Effect::Deny && self.risk.is_none() {
            return Err("allow and ask decisions require a risk rating");
        }
        if self.effect != Effect::Allow && self.reasons.is_empty() {
            return Err("deny and ask decisions require a reason");
        }
        for reason in &self.reasons {
            reason.validate_wire()?;
        }
        let unrated = self.reasons.iter().any(Reason::requires_unrated_denial);
        if unrated && (self.effect != Effect::Deny || self.risk.is_some()) {
            return Err("a pre-rating failure requires an unrated denial");
        }
        if (self.effect == Effect::Ask) != self.approval.is_some() {
            return Err("only ask decisions carry an approval ID");
        }
        if let Some(constraints) = &self.constraints {
            if self.effect != Effect::Allow {
                return Err("only an allowed execution carries constraints");
            }
            constraints.validate_wire()?;
        }
        Ok(())
    }

    /// Verify fields that depend on the original request. Pre-rating denials
    /// carry an explicit null even for actions that would otherwise be rateable.
    ///
    /// # Errors
    /// Returns an error if the decision does not describe this call.
    pub fn validate_for(&self, request: &CallRequest) -> Result<(), &'static str> {
        self.validate_wire()?;
        request.validate_wire()?;
        if self.call != request.call {
            return Err("decision belongs to a different call");
        }
        let expected = request.minimum_risk();
        if self.risk.is_some() && self.risk != expected {
            return Err("decision risk differs from the highest action risk");
        }
        if self.risk.is_none()
            && expected.is_some()
            && !self
                .reasons
                .iter()
                .any(|reason| reason.requires_unrated_denial() || reason.code == "mode_read_only")
        {
            return Err("a rated denial requires the highest action risk");
        }
        let has_execute = request
            .actions
            .iter()
            .any(|a| matches!(a, Action::Execute { .. }));
        if self.constraints.is_some() != (self.effect == Effect::Allow && has_execute) {
            return Err("an allowed execution requires constraints");
        }
        Ok(())
    }
}
