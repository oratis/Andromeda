//! An operator's change through `/v2/changes` (T08 §4.11): submitted, its
//! T02 decision read from the change's state (`changes.rs` `submit`), and
//! applied when approved. Shared by `rescue reset-routes` online and
//! `setup`; each says the outcomes in its own words.
//!
//! - **Approved** (T02 §4.10 row 3: full principal separation): applied
//!   with the digest andromedad gave (`expected_digest`).
//! - **T02 asks**: the change is left waiting for its approval (T10
//!   §4.6.3; release item 35 lets `approvals approve` approve a change,
//!   checked as the console checks it). Nothing applies it on its own, so
//!   each command names the approval to approve and the change to apply
//!   then (`andromeda change apply`), and exits 6 without waiting.
//! - **Rejected**: T02's deny or a policy code is exit 5; a validation
//!   refusal (`decision` null) is exit 1, as 422 `invalid_change` is (T10
//!   §4.4); a stale base (`generation_conflict`) is no refusal of the
//!   change: it is superseded, as at apply (exit 6, run it again).
//! - **Applied** (ADR 0007): verified; applied but unverified and not
//!   rolled back (`result.verified: false`); rolled back after a failed
//!   verification (422 `invalid_change`, `details.reason:
//!   verification_failed`); superseded by another generation (409
//!   `generation_conflict`); no answer, so not known.

use std::time::Duration;

use serde_json::{Value, json};

use crate::client::{Client, ClientError, Method};
use crate::output::sanitize_line;

/// Activation, reload and verification (`model.route` included, F07-A7).
pub(crate) const APPLY_DEADLINE: Duration = Duration::from_secs(15 * 60);

/// What T02 made of a submitted change.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Submitted {
    Approved {
        id: String,
        digest: String,
    },
    /// T02 asks; the change waits for the approval `approval` (the
    /// decision's, when andromedad gave one).
    NeedsApproval {
        id: String,
        reasons: String,
        approval: Option<String>,
    },
    /// Rejected at submission: `policy` when T02 denied it or its code is
    /// a policy code.
    Refused {
        id: String,
        reasons: String,
        policy: bool,
    },
    /// Rejected because another generation is current now than the one
    /// the change was based on (`generation_conflict`): run it again.
    Superseded {
        id: String,
    },
    /// A state that is none of those: not known to be anything.
    Unknown {
        id: String,
        why: String,
    },
}

/// Why a submission has no [`Submitted`].
#[derive(Debug)]
pub(crate) enum SubmitError {
    /// andromedad's answer did not carry `field` (about `change`, when it
    /// gave an id).
    Unclear {
        field: &'static str,
        change: Option<String>,
    },
    Client(ClientError),
}

/// What became of an approved change's apply.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Applied {
    Verified {
        generation: Option<u64>,
    },
    /// Applied, but its verification failed and it could not be rolled
    /// back: it needs a person.
    Unverified {
        generation: Option<u64>,
        code: String,
    },
    RolledBack {
        reason: String,
    },
    Superseded,
    Unknown {
        why: String,
    },
}

/// A string field, sanitized, when it is one and not empty.
pub(crate) fn text(value: &Value) -> Option<String> {
    value.as_str().filter(|v| !v.is_empty()).map(sanitize_line)
}

/// `POST /v2/changes` with `body`; andromedad's answer and what T02 made
/// of it. A change T02 asks about is withdrawn here (module doc).
pub(crate) fn submit(client: &Client, body: &Value) -> Result<(Value, Submitted), SubmitError> {
    let proposed = client
        .send(Method::Post, "/v2/changes", Some(body))
        .map_err(SubmitError::Client)?;
    let change = &proposed["change"];
    let id = text(&change["id"]).ok_or(SubmitError::Unclear {
        field: "change.id",
        change: None,
    })?;
    let digest = text(&change["digest"]).ok_or_else(|| SubmitError::Unclear {
        field: "change.digest",
        change: Some(id.clone()),
    })?;
    let reasons = |change: &Value| -> Vec<String> {
        change["decision"]["reasons"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r["code"].as_str())
            .map(sanitize_line)
            .collect()
    };
    let submitted = match change["state"].as_str() {
        Some("approved") => Submitted::Approved { id, digest },
        Some("awaiting_approval") => Submitted::NeedsApproval {
            id,
            reasons: reasons(change).join(", "),
            approval: text(&change["decision"]["approval"]).filter(|approval| whole(approval)),
        },
        Some("rejected") => {
            let mut why = reasons(change);
            if why.is_empty()
                && let Some(code) = text(&change["result"]["code"])
            {
                why.push(code);
            }
            // A stale base is no refusal of the change itself.
            if why.iter().any(|code| code == "generation_conflict")
                || change["result"]["code"] == "generation_conflict"
            {
                return Ok((proposed, Submitted::Superseded { id }));
            }
            let policy = change["decision"]["effect"] == "deny"
                || why.iter().any(|r| crate::failure::is_policy_code(r));
            Submitted::Refused {
                id,
                reasons: why.join(", "),
                policy,
            }
        }
        other => Submitted::Unknown {
            id,
            why: format!(
                "andromedad answered state {}",
                sanitize_line(other.unwrap_or("(none)"))
            ),
        },
    };
    Ok((proposed, submitted))
}

/// An id printed in a command to run: one token, nothing a terminal or a
/// shell would read as more.
fn whole(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// `POST /v2/changes/{id}/withdraw`: whether andromedad says the change
/// is withdrawn now.
pub(crate) fn withdraw(client: &Client, id: &str) -> bool {
    client
        .send(Method::Post, &format!("/v2/changes/{id}/withdraw"), None)
        .is_ok_and(|answer| answer["change"]["state"] == "withdrawn")
}

/// `POST /v2/changes/{id}/apply` for an approved change (it does not go
/// back to awaiting an approval): andromedad's answer, when it gave one,
/// and what became of the change. Any other refusal is the client error.
pub(crate) fn apply(
    client: &Client,
    id: &str,
    digest: &str,
) -> (Option<Value>, Result<Applied, ClientError>) {
    let path = format!("/v2/changes/{id}/apply");
    let body = json!({"expected_digest": digest});
    match client.send_within(Method::Post, &path, Some(&body), APPLY_DEADLINE) {
        Ok(answer) => {
            let after = &answer["change"];
            let generation = after["result"]["generation"].as_u64();
            let applied = match after["state"].as_str() {
                Some("applied") if after["result"]["verified"] == false => Applied::Unverified {
                    generation,
                    code: text(&after["result"]["code"]).unwrap_or_default(),
                },
                Some("applied") => Applied::Verified { generation },
                other => Applied::Unknown {
                    why: format!("andromedad answered state {}", other.unwrap_or("none")),
                },
            };
            (Some(answer), Ok(applied))
        }
        Err(error) => (None, refused_apply(error)),
    }
}

/// An apply andromedad refused, or did not answer (module doc).
fn refused_apply(error: ClientError) -> Result<Applied, ClientError> {
    let ClientError::Http(failure) = &error else {
        return Ok(Applied::Unknown {
            why: sanitize_line(&error.to_string()),
        });
    };
    let reason = failure.details.as_ref().map(|d| &d["reason"]);
    match (failure.status, failure.code.as_deref()) {
        (422, Some("invalid_change")) if reason.is_some_and(|r| r == "verification_failed") => {
            Ok(Applied::RolledBack {
                reason: sanitize_line(failure.message.as_deref().unwrap_or("")),
            })
        }
        (409, Some("generation_conflict")) => Ok(Applied::Superseded),
        _ => Err(error),
    }
}

/// Standard base64 with padding (RFC 4648 §4), for `content_b64`: the CLI
/// has no base64 crate, and andromeda-core deliberately keeps none.
pub(crate) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_rfc_4648() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded, "{plain}");
        }
    }
}
