//! The object a human approves and its digest (T02 §4.12).
//!
//! Approval binds to this digest, never to an approval ID or a summary. Any
//! change in the actions, the grants that would be offered, the generation,
//! the posture or the taint state yields a different digest, so an approval
//! cannot be reused for a different call.

use andromeda_core::{Action, CallId, EnvelopeId, GenerationId, Resource, SessionId, encoding};
use serde::Serialize;
use sha2::{Digest as _, Sha256};

/// Domain prefix of the approval digest, terminated by a line feed.
pub const APPROVAL_DOMAIN: &str = "andromeda.approval.v2\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalSubject {
    pub session: SessionId,
    pub envelope: EnvelopeId,
    pub call: CallId,
    pub tool: String,
    /// Complete typed actions in request order.
    pub actions: Vec<Action>,
    pub input_digest: String,
    pub generation: GenerationId,
    pub posture_digest: String,
    pub change_digest: Option<String>,
    /// The smallest resource each uncovered unit needs.
    pub offered_grants: Vec<Resource>,
    pub tainted: bool,
    /// Sorted and deduplicated.
    pub reason_codes: Vec<String>,
}

/// `sha256_hex("andromeda.approval.v2\n" + canonical_json(subject))`.
///
/// # Panics
/// Never: every field serializes to JSON (paths in actions are validated UTF-8).
#[must_use]
pub fn approval_digest(subject: &ApprovalSubject) -> String {
    let value = serde_json::to_value(subject).expect("an approval subject serializes to JSON");
    let mut hash = Sha256::new();
    hash.update(APPROVAL_DOMAIN.as_bytes());
    hash.update(encoding::canonical_json::to_string(&value).as_bytes());
    encoding::hex::encode(&hash.finalize())
}
