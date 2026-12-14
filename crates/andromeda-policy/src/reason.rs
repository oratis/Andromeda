//! Stable reason codes (T02 §4.8).
//!
//! Codes are part of the wire contract and audit search: renaming one is a
//! breaking change. Messages are for people and may change freely. Adding a
//! code means editing T02 §4.8 and the locked test in `tests/reasons.rs`.

use andromeda_core::{Effect, Reason};

macro_rules! codes {
    ($($variant:ident => $code:literal, $effect:ident;)+) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum ReasonCode { $($variant),+ }

        impl ReasonCode {
            /// Every code in registry order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $code),+ }
            }

            /// The effect a decision carrying this reason has (T02 §4.8 "效果").
            #[must_use]
            pub const fn effect(self) -> Effect {
                match self { $(Self::$variant => Effect::$effect),+ }
            }

            #[must_use]
            pub fn from_code(code: &str) -> Option<Self> {
                match code { $($code => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

codes! {
    Stopped => "stopped", Deny;
    PrincipalMismatch => "principal_mismatch", Deny;
    EnvelopeExpired => "envelope_expired", Deny;
    EnvelopeStale => "envelope_stale", Deny;
    UnsupportedCallShape => "unsupported_call_shape", Deny;
    InvalidAction => "invalid_action", Deny;
    ModeReadOnly => "mode_read_only", Deny;
    Ring0Immutable => "ring0_immutable", Deny;
    DenyRule => "deny_rule", Deny;
    HumanOnly => "human_only", Deny;
    NoGrant => "no_grant", Deny;
    GrantExpired => "grant_expired", Deny;
    BudgetExhausted => "budget_exhausted", Deny;
    PostureViolation => "posture_violation", Deny;
    ClassificationMismatch => "classification_mismatch", Deny;
    GenerationConflict => "generation_conflict", Deny;
    ApprovalDenied => "approval_denied", Deny;
    ApprovalExpired => "approval_expired", Deny;
    SessionClosed => "session_closed", Deny;
    TooManyPending => "too_many_pending", Deny;
    GrantRequired => "grant_required", Ask;
    NeedsConfirmation => "needs_confirmation", Ask;
    ModeAskMutating => "mode_ask_mutating", Ask;
    TaintedSession => "tainted_session", Ask;
    Ring1Loosen => "ring1_loosen", Ask;
    ExecutableContent => "executable_content", Ask;
    AddsEgress => "adds_egress", Ask;
    AddsSecretRef => "adds_secret_ref", Ask;
    AddsPackage => "adds_package", Ask;
    RemovesDefaultRoute => "removes_default_route", Ask;
    EgressNotEnforced => "egress_not_enforced", Ask;
    ToolProgramExposed => "tool_program_exposed", Ask;
    ApprovalPending => "approval_pending", Ask;
    ApprovalStale => "approval_stale", Ask;
    Approved => "approved", Allow;
    ConfirmedThisSession => "confirmed_this_session", Allow;
    OperatorProposed => "operator_proposed", Allow;
}

impl ReasonCode {
    /// Outcomes reached before rating, or that cannot be rated. A decision
    /// with any of these is an unrated denial (`risk: null`, ADR 0013).
    #[must_use]
    pub const fn unrated(self) -> bool {
        matches!(
            self,
            Self::Stopped
                | Self::PrincipalMismatch
                | Self::EnvelopeExpired
                | Self::EnvelopeStale
                | Self::SessionClosed
                | Self::UnsupportedCallShape
                | Self::InvalidAction
                | Self::Ring0Immutable
        )
    }

    /// A detail for the person approving, not a ground for the effect: it
    /// never decides, so it is never a rejected change's `result`
    /// (`tool_program_exposed`, T02 §4.5).
    #[must_use]
    pub const fn detail(self) -> bool {
        matches!(self, Self::ToolProgramExposed)
    }

    /// The wire reason with a human-readable message.
    #[must_use]
    pub fn reason(self, message: impl Into<String>) -> Reason {
        Reason {
            code: self.as_str().to_owned(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
