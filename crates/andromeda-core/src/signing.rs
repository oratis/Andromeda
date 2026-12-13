//! Domain-separated Ed25519 signatures for typed Andromeda contracts.

use ed25519_dalek::{Signature, Signer};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::capability_signing::CapabilityKeyring;
pub use crate::capability_signing::{CapabilitySignatureStatus as SignatureStatus, SignatureError};
use crate::encoding::{canonical_json, hex};
use crate::envelope::Envelope;
use crate::{Capability, CapabilitySignature, Grant, SignatureHex};

/// The domain is part of the signed message. Use a distinct domain per contract and version.
pub trait Signable: Serialize {
    const DOMAIN: &'static str;
}

impl Signable for Capability {
    const DOMAIN: &'static str = "andromeda-capability-v1";
}

impl Signable for Grant {
    const DOMAIN: &'static str = "andromeda.grant.v2";
}

impl Signable for Envelope {
    const DOMAIN: &'static str = "andromeda.envelope.v2";
}

/// Encode the domain, a single LF and canonical JSON with the top-level signature removed.
/// Signatures of nested objects are retained.
///
/// # Errors
/// Returns an error if the contract does not serialize to a JSON object.
pub fn signing_bytes<T: Signable>(value: &T) -> Result<Vec<u8>, SignatureError> {
    let mut json = serde_json::to_value(value)
        .map_err(|error| SignatureError::Canonicalize(error.to_string()))?;
    let object = json
        .as_object_mut()
        .ok_or_else(|| SignatureError::Canonicalize("expected a contract object".into()))?;
    object.remove("signature");
    let mut bytes = T::DOMAIN.as_bytes().to_vec();
    bytes.push(b'\n');
    bytes.extend_from_slice(canonical_json::to_string(&json).as_bytes());
    Ok(bytes)
}

/// First eight bytes of SHA-256 over the raw public key, in lowercase hex.
#[must_use]
pub fn key_id(key: &VerifyingKey) -> String {
    hex::encode(&Sha256::digest(key.as_bytes())[..8])
}

/// Trusted public keys indexed by their derived identifiers.
#[derive(Debug, Clone, Default)]
pub struct Keyring(CapabilityKeyring);

impl Keyring {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: VerifyingKey) -> String {
        let id = key_id(&key);
        self.0.insert_key(id.clone(), key);
        id
    }

    /// Register a trusted public key from its hex representation.
    ///
    /// # Errors
    /// Returns an error if the key is malformed.
    pub fn insert_hex(&mut self, public_key_hex: &str) -> Result<String, SignatureError> {
        Ok(self.insert(decode_verifying_key(public_key_hex)?))
    }
}

pub(crate) fn decode_verifying_key(input: &str) -> Result<VerifyingKey, SignatureError> {
    let bytes = hex::decode(input).map_err(|error| SignatureError::Hex(error.to_string()))?;
    let array: &[u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| SignatureError::KeyLength(bytes.len()))?;
    VerifyingKey::from_bytes(array).map_err(|error| SignatureError::VerifyingKey(error.to_string()))
}

/// Sign a typed contract with a caller-supplied key.
///
/// # Errors
/// Returns an error if the contract cannot be encoded.
pub fn sign<T: Signable>(
    key: &SigningKey,
    value: &T,
) -> Result<CapabilitySignature, SignatureError> {
    Ok(sign_message(
        key,
        key_id(&key.verifying_key()),
        &signing_bytes(value)?,
    ))
}

pub(crate) fn sign_message(
    key: &SigningKey,
    key_id: String,
    message: &[u8],
) -> CapabilitySignature {
    CapabilitySignature {
        key_id,
        sig: SignatureHex::from_bytes(key.sign(message).to_bytes()),
    }
}

/// Verify the supplied detached signature against the contract's typed domain.
#[must_use]
pub fn verify<T: Signable>(
    ring: &Keyring,
    value: &T,
    sig: &CapabilitySignature,
) -> SignatureStatus {
    verify_detached(ring.0.get(&sig.key_id), value, sig)
}

pub(crate) fn verify_detached<T: Signable>(
    verifying_key: Option<&VerifyingKey>,
    value: &T,
    signature: &CapabilitySignature,
) -> SignatureStatus {
    let Some(verifying_key) = verifying_key else {
        return SignatureStatus::UnknownKey {
            key_id: signature.key_id.clone(),
        };
    };
    let signature_bytes = match signature.sig.decode() {
        Ok(bytes) => bytes,
        Err(error) => {
            return SignatureStatus::Malformed {
                reason: format!("signature hex: {error}"),
            };
        }
    };
    let signature_array: [u8; 64] = match signature_bytes.as_slice().try_into() {
        Ok(array) => array,
        Err(_) => {
            return SignatureStatus::Malformed {
                reason: format!(
                    "ed25519 signature must be 64 bytes, got {}",
                    signature_bytes.len()
                ),
            };
        }
    };
    let message = match signing_bytes(value) {
        Ok(message) => message,
        Err(error) => {
            return SignatureStatus::Malformed {
                reason: error.to_string(),
            };
        }
    };
    // `verify_strict` rejects non-canonical signatures and small-order keys,
    // closing signature-malleability gaps that plain `verify` would accept.
    match verifying_key.verify_strict(&message, &Signature::from_bytes(&signature_array)) {
        Ok(()) => SignatureStatus::Verified {
            key_id: signature.key_id.clone(),
        },
        Err(error) => SignatureStatus::Invalid {
            key_id: signature.key_id.clone(),
            reason: error.to_string(),
        },
    }
}
