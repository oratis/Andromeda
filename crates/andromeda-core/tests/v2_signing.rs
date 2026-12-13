//! Signature contracts across persisted v1 capabilities and v2 grants and envelopes.

use andromeda_core::encoding::hex;
use andromeda_core::envelope::Envelope;
use andromeda_core::signing::{
    Keyring, Signable, SignatureStatus, SigningKey, key_id, sign, signing_bytes, verify,
};
use andromeda_core::{Capability, CapabilitySignature, Grant};
use serde::Serialize;
use serde_json::{Value, json};

const ID: &str = "6d1f0a4e-7c3b-4b0e-9f2a-1c5d8e3b7a90";
const SESSION: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";

// Public test vector from RFC 8032 section 7.1, test 1.
const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

fn issuer() -> (SigningKey, Keyring) {
    let seed = hex::decode(SEED).unwrap().try_into().unwrap();
    let key = SigningKey::from_bytes(&seed);
    let mut ring = Keyring::new();
    assert_eq!(hex::encode(key.verifying_key().as_bytes()), PUBLIC);
    assert_eq!(ring.insert_hex(PUBLIC).unwrap(), "21fe31dfa154a261");
    assert_eq!(key_id(&key.verifying_key()), "21fe31dfa154a261");
    (key, ring)
}

fn grant(operations: &[&str]) -> Grant {
    serde_json::from_value(json!({
        "id": ID, "issued_to": "harness", "session": SESSION,
        "resource":{"type":"package","manager":"apt","names":["make"],"operations":operations},
        "issued_at":"2026-12-03T00:00:00Z","expires_at":"2026-12-04T00:00:00Z",
        "confirmation":"always","budget":{"uses":1},"source":{"from":"operator"},
        "signature":{"key_id":"0000000000000000","sig":"00".repeat(64)}
    }))
    .unwrap()
}

fn envelope(signed_grant: &Grant) -> Envelope {
    serde_json::from_value(json!({
        "id":ID,"session":SESSION,"issued_to":"harness","generation":1,"mode":"ask_mutating",
        "origin":{"origin":"interactive"},"grants":[signed_grant],"budget":{"uses":1},
        "posture_digest":"ab".repeat(32),"issued_at":"2026-12-03T00:00:00Z",
        "expires_at":"2026-12-04T00:00:00Z","signature":{"key_id":"0000000000000000","sig":"00".repeat(64)}
    }))
    .unwrap()
}

#[test]
fn signed_package_binds_every_field_and_normalizes_operation_order() {
    let (key, ring) = issuer();
    let mut original = grant(&["upgrade", "install"]);
    original.signature = sign(&key, &original).unwrap();
    let sig = &original.signature;
    assert!(verify(&ring, &original, sig).is_verified());
    assert!(
        signing_bytes(&original)
            .unwrap()
            .starts_with(b"andromeda.grant.v2\n{")
    );
    assert_eq!(sign(&key, &grant(&["install", "upgrade"])).unwrap(), *sig);
    assert_eq!(sig.key_id, "21fe31dfa154a261");
    // Independently encoded with sorted, compact JSON and signed by OpenSSL.
    assert_eq!(
        sig.sig,
        concat!(
            "eb8462b4c529b409962d26995ee2270ef1a2851cfe80967b375d32f8c1d64fd3",
            "d50bebb64f6e53452a2c24a8a51da05f98f3e8f65ad8b191c8adcbd71a74f501"
        )
    );

    for (pointer, new_value) in [
        ("/id", json!(SESSION)),
        ("/issued_to", json!("operator")),
        ("/session", Value::Null),
        ("/resource/manager", json!("npm")),
        ("/resource/names", json!(["*"])),
        (
            "/resource/operations",
            json!(["install", "remove", "upgrade"]),
        ),
        ("/issued_at", json!("2026-12-02T00:00:00Z")),
        ("/expires_at", Value::Null),
        ("/confirmation", json!("never")),
        ("/budget/uses", json!(2)),
        ("/source", json!({"from":"generation","generation":1})),
    ] {
        let mut wire = serde_json::to_value(&original).unwrap();
        *wire.pointer_mut(pointer).unwrap() = new_value;
        let altered: Grant = serde_json::from_value(wire).unwrap();
        assert!(
            matches!(
                verify(&ring, &altered, sig),
                SignatureStatus::Invalid { .. }
            ),
            "{pointer}"
        );
    }

    let null_ring = Keyring::new();
    assert!(matches!(
        verify(&null_ring, &original, sig),
        SignatureStatus::UnknownKey { .. }
    ));
    for malformed in ["", "not hex", "abab"] {
        let broken = CapabilitySignature {
            key_id: sig.key_id.clone(),
            sig: malformed.into(),
        };
        assert!(matches!(
            verify(&ring, &original, &broken),
            SignatureStatus::Malformed { .. }
        ));
    }
}

#[test]
fn envelope_signature_covers_grants_including_their_signatures() {
    let (key, ring) = issuer();
    let mut child = grant(&["install"]);
    child.signature = sign(&key, &child).unwrap();
    let mut env = envelope(&child);
    env.signature = sign(&key, &env).unwrap();
    assert_eq!(
        env.signature.sig,
        concat!(
            "5bc41cc2c7143ae9455d38d4f1ef37f24ae8b9699a5f8362c202f840686ef538",
            "d664b35a3cd84c59e14142d656a42c1f046ab8e53b7ab1ad3e498cec8932940b"
        )
    );
    let wire = serde_json::to_string_pretty(&env).unwrap();
    let env: Envelope = serde_json::from_str(&wire).unwrap();
    let message = signing_bytes(&env).unwrap();
    let payload = message.strip_prefix(b"andromeda.envelope.v2\n").unwrap();
    let json: Value = serde_json::from_slice(payload).unwrap();
    assert!(json.get("signature").is_none());
    assert_eq!(
        json["grants"][0]["signature"],
        serde_json::to_value(&child.signature).unwrap()
    );
    assert!(verify(&ring, &env, &env.signature).is_verified());
    assert!(verify(&ring, &child, &child.signature).is_verified());

    for (pointer, new_value) in [
        ("/id", json!(SESSION)),
        ("/session", json!(ID)),
        ("/generation", json!(2)),
        ("/mode", json!("auto")),
        ("/origin", json!({"origin":"heartbeat"})),
        ("/grants/0/signature/key_id", json!("0000000000000000")),
        ("/grants/0/signature/sig", json!("ef".repeat(64))),
        ("/grants/0/resource/operations", json!(["remove"])),
        ("/grants", json!([])),
        ("/budget/uses", json!(2)),
        ("/posture_digest", json!("01".repeat(32))),
        ("/issued_at", json!("2026-12-02T00:00:00Z")),
        ("/expires_at", json!("2026-12-05T00:00:00Z")),
    ] {
        let mut altered = serde_json::to_value(&env).unwrap();
        *altered.pointer_mut(pointer).unwrap() = new_value;
        let altered: Envelope = serde_json::from_value(altered).unwrap();
        assert!(
            matches!(
                verify(&ring, &altered, &env.signature),
                SignatureStatus::Invalid { .. }
            ),
            "{pointer}"
        );
    }
}

#[test]
fn signatures_cannot_cross_domains_even_when_payloads_are_identical() {
    #[derive(Serialize)]
    #[serde(transparent)]
    struct SamePayload<'a>(&'a Grant);
    impl Signable for SamePayload<'_> {
        const DOMAIN: &'static str = Envelope::DOMAIN;
    }
    #[derive(Serialize)]
    #[serde(transparent)]
    struct LegacyPayload<'a>(&'a Grant);
    impl Signable for LegacyPayload<'_> {
        const DOMAIN: &'static str = Capability::DOMAIN;
    }
    let (key, ring) = issuer();
    let g = grant(&["install"]);
    let sig = sign(&key, &g).unwrap();
    let other = SamePayload(&g);
    let v1 = LegacyPayload(&g);
    assert!(matches!(
        verify(&ring, &other, &sig),
        SignatureStatus::Invalid { .. }
    ));
    assert!(matches!(
        verify(&ring, &v1, &sig),
        SignatureStatus::Invalid { .. }
    ));
    assert!(matches!(
        verify(&ring, &other, &sign(&key, &v1).unwrap()),
        SignatureStatus::Invalid { .. }
    ));
}

/// T03-17 (#398 architecture review): `sig` became `SignatureHex`, which
/// holds the canonical form as bytes and any other text as received. The
/// old field was a plain `String`, so it took any JSON string; the new one
/// takes the same and gives it back unchanged. An envelope whose own
/// signature and whose grant's signature are upper case serializes back
/// byte for byte, and its signing bytes (and so any digest of them) are
/// those of the text it came with. Verification is strict (T01, coordinator
/// 2026-12-13): only the canonical lowercase text verifies; the same
/// signature in upper case or padded is `Malformed`, so one signature has
/// one accepted text.
#[test]
fn a_noncanonical_signature_reads_back_byte_identical_and_never_verifies() {
    use andromeda_core::encoding::canonical_json;
    let (key, ring) = issuer();
    let mut child = grant(&["install"]);
    child.signature = sign(&key, &child).unwrap();
    let mut env = envelope(&child);
    env.signature = sign(&key, &env).unwrap();
    let lower = serde_json::to_string(&env).unwrap();
    let upper_sig = |s: &CapabilitySignature| s.sig.to_string().to_uppercase();
    let upper = lower
        .replace(&env.signature.sig.to_string(), &upper_sig(&env.signature))
        .replace(
            &child.signature.sig.to_string(),
            &upper_sig(&child.signature),
        );
    assert_ne!(upper, lower);
    let parsed: Envelope = serde_json::from_str(&upper).unwrap();
    assert_eq!(serde_json::to_string(&parsed).unwrap(), upper);
    assert_eq!(
        serde_json::to_value(&parsed).unwrap(),
        serde_json::from_str::<Value>(&upper).unwrap()
    );
    // The signing bytes are the received document's, without its signature.
    let mut document: Value = serde_json::from_str(&upper).unwrap();
    document.as_object_mut().unwrap().remove("signature");
    let mut expected = b"andromeda.envelope.v2\n".to_vec();
    expected.extend_from_slice(canonical_json::to_string(&document).as_bytes());
    assert_eq!(signing_bytes(&parsed).unwrap(), expected);
    assert_ne!(
        signing_bytes(&parsed).unwrap(),
        signing_bytes(&env).unwrap()
    );
    // One signature, one accepted text: the lowercase grant and envelope
    // verify; the same signatures upper case or padded are `Malformed`.
    let upper_grant = &parsed.grants[0];
    assert!(matches!(
        verify(&ring, upper_grant, &upper_grant.signature),
        SignatureStatus::Malformed { .. }
    ));
    assert!(verify(&ring, &child, &child.signature).is_verified());
    let lower = env.signature.sig.to_string();
    for text in [
        upper_sig(&env.signature),
        format!(" {lower}"),
        format!("{lower}\n"),
    ] {
        let other = CapabilitySignature {
            key_id: env.signature.key_id.clone(),
            sig: text.clone().into(),
        };
        assert_ne!(other, env.signature);
        assert_eq!(serde_json::to_value(&other.sig).unwrap(), json!(text));
        assert!(
            matches!(
                verify(&ring, &env, &other),
                SignatureStatus::Malformed { .. }
            ),
            "{text:?}"
        );
    }
    assert!(verify(&ring, &env, &env.signature).is_verified());
}
