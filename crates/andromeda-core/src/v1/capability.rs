use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Stable identifier for a capability grant request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CapabilityId(Uuid);

impl CapabilityId {
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for CapabilityId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for CapabilityId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for CapabilityId {
    type Err = uuid::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value).map(Self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAccess {
    Read,
    Write,
    ReadWrite,
}

impl FileAccess {
    #[must_use]
    pub const fn permits(self, requested: Self) -> bool {
        matches!(
            (self, requested),
            (Self::ReadWrite, _) | (Self::Read, Self::Read) | (Self::Write, Self::Write)
        )
    }
}

/// Resource scope. Secret values are intentionally never stored here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CapabilityResource {
    /// Grants file access under `root` (after lexical normalization).
    Files { root: PathBuf, access: FileAccess },
    /// Grants network access to exactly `host` (no subdomains).
    ///
    /// The host is compared case-insensitively after normalization
    /// (lowercased, trailing dot stripped). When `port` is `Some`, the
    /// capability only covers action targets that carry an explicit matching
    /// `:port` suffix; when `None`, any port is covered.
    Network { host: String, port: Option<u16> },
    /// Grants a change to one named system setting.
    SystemSetting { key: String },
    /// Grants one operation on one external service.
    ///
    /// `service` must not contain `':'` — action targets use the
    /// `service:operation` format and are split at the first `':'`, so a
    /// colon inside the service name would make matching ambiguous. The
    /// policy engine refuses to match such capabilities.
    ExternalService { service: String, operation: String },
}

/// A detached ed25519 signature by the issuer that vouched for a capability.
///
/// `key_id` selects the verifying key from a
/// [`CapabilityKeyring`](crate::capability_signing::CapabilityKeyring); `sig`
/// is the 64-byte ed25519 signature as 128 lowercase hex characters, over the
/// bytes produced by
/// [`canonical_signing_bytes`](crate::capability_signing::canonical_signing_bytes).
/// Hex, not base64, matching every other opaque byte string in this workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySignature {
    pub key_id: String,
    pub sig: SignatureHex,
}

/// [`CapabilitySignature::sig`]: hex text, on the wire and in `Display`
/// and `Debug` exactly as received. Text in the form signing produces (128
/// lowercase hex characters) is held as its 64 bytes, anything else as the
/// text itself. Only the first verifies: any other text (upper case,
/// padded, another length) still reads back byte-identical but is
/// `Malformed` to verification (T01: signature malleability; only our
/// signers produce envelopes). A session's envelope holds one per grant:
/// bytes are 64 in place of a 128-byte heap string (T03-17).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SignatureHex(SignatureRepr);

#[derive(Clone, PartialEq, Eq, Hash)]
enum SignatureRepr {
    Bytes([u8; 64]),
    Text(String),
}

impl SignatureHex {
    #[must_use]
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(SignatureRepr::Bytes(bytes))
    }

    /// The 64 bytes, when the text is the canonical form (128 lowercase
    /// hex characters); `None` for any other text, which never verifies.
    #[must_use]
    pub fn canonical_bytes(&self) -> Option<&[u8; 64]> {
        match &self.0 {
            SignatureRepr::Bytes(bytes) => Some(bytes),
            SignatureRepr::Text(_) => None,
        }
    }

    fn write_hex<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        match &self.0 {
            SignatureRepr::Bytes(bytes) => {
                const DIGITS: &[u8; 16] = b"0123456789abcdef";
                let mut text = [0_u8; 128];
                for (i, byte) in bytes.iter().enumerate() {
                    text[2 * i] = DIGITS[usize::from(byte >> 4)];
                    text[2 * i + 1] = DIGITS[usize::from(byte & 0x0f)];
                }
                // Hex digits are ASCII.
                f(std::str::from_utf8(&text).unwrap_or_default())
            }
            SignatureRepr::Text(text) => f(text),
        }
    }
}

impl From<String> for SignatureHex {
    fn from(text: String) -> Self {
        let canonical = text.len() == 128
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        match crate::encoding::hex::decode(&text) {
            Ok(bytes) if canonical => match <[u8; 64]>::try_from(bytes) {
                Ok(bytes) => Self::from_bytes(bytes),
                Err(_) => Self(SignatureRepr::Text(text)),
            },
            _ => Self(SignatureRepr::Text(text)),
        }
    }
}

impl From<&str> for SignatureHex {
    fn from(text: &str) -> Self {
        Self::from(text.to_owned())
    }
}

impl fmt::Display for SignatureHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_hex(|text| f.write_str(text))
    }
}

impl fmt::Debug for SignatureHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_hex(|text| fmt::Debug::fmt(text, f))
    }
}

impl PartialEq<str> for SignatureHex {
    fn eq(&self, other: &str) -> bool {
        self.write_hex(|text| text == other)
    }
}

impl PartialEq<&str> for SignatureHex {
    fn eq(&self, other: &&str) -> bool {
        self == *other
    }
}

impl Serialize for SignatureHex {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.write_hex(|text| serializer.serialize_str(text))
    }
}

impl<'de> Deserialize<'de> for SignatureHex {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::from)
    }
}

/// A scoped permission proposed by a plan and granted by host policy or a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub id: CapabilityId,
    pub resource: CapabilityResource,
    pub issued_to: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    /// Detached signature by a trusted issuer, when one exists.
    ///
    /// **`Option`, deliberately.** No capability *issuer* exists in this
    /// repository yet, so making the field mandatory would reject every
    /// capability that can be produced today — including every record already
    /// persisted by a running `taskd`. Instead the requirement lives in
    /// deployment configuration: `andromeda-runtime`'s `CapabilityAdmission`
    /// refuses unsigned capabilities whenever a keyring is configured, and the
    /// type keeps parsing old, unsigned records so an upgrade does not orphan
    /// them.
    ///
    /// Omitted from serialized output when absent, so an unsigned capability's
    /// JSON is byte-identical to what earlier versions wrote.
    ///
    /// A signature says "a holder of this key vouched for this grant". It does
    /// **not** say the grant is safe to execute, and on its own it does not
    /// close the self-issuance gap: whoever holds the key is the issuer, and
    /// today that is whoever runs the signing helper. The gap closes when a
    /// trusted host component owns the key and the caller cannot reach it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<CapabilitySignature>,
    /// Reserved; not yet enforced (no executor exists). Single-use
    /// consumption — invalidating the capability after its first successful
    /// execution — will belong to the runtime execution layer once it exists;
    /// there is no such layer today, so nothing consumes or invalidates this
    /// flag. The policy engine treats a `single_use` capability like any other
    /// grant.
    pub single_use: bool,
}

impl Capability {
    /// Whether the capability is valid at `now`: it must already have been
    /// issued (`now >= issued_at`) and must not have expired.
    #[must_use]
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        now >= self.issued_at && self.expires_at.is_none_or(|expires_at| now < expires_at)
    }

    #[must_use]
    pub fn permits_file(&self, path: &Path, access: FileAccess) -> bool {
        let CapabilityResource::Files {
            root,
            access: granted,
        } = &self.resource
        else {
            return false;
        };

        granted.permits(access)
            && normalized_absolute(path).is_some_and(|candidate| {
                normalized_absolute(root).is_some_and(|root| candidate.starts_with(root))
            })
    }
}

/// Lexically normalizes an absolute path, resolving `.` and `..` components.
///
/// Returns `None` when the path is relative or when a `..` component would
/// climb past the root. Callers making security decisions must treat `None`
/// as a denial.
///
/// This is a purely lexical operation: symlinks are not resolved, so
/// `/workspace/link/../x` may normalize differently from what the kernel
/// would resolve. Executors must re-validate with `realpath`/`openat`
/// semantics before touching the filesystem.
#[must_use]
pub fn normalized_absolute(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    Some(normalized)
}

/// Isolation supplied by the executor.
///
/// The variants do not form a single linear strength hierarchy: `Brokered`
/// means external side effects are proxied through the host broker, which is
/// a *channel* property, not a memory/execution isolation guarantee. Policy
/// decisions must therefore use [`IsolationLevel::satisfies`] rather than the
/// derived comparison operators. `Ord`/`PartialOrd` are kept only for stable
/// sorting and carry no security meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationLevel {
    None,
    Sandbox,
    MicroVm,
    Brokered,
}

impl IsolationLevel {
    /// Whether this (provided) isolation level meets a `required` level.
    ///
    /// Semantic matrix:
    ///
    /// - `None` is satisfied by every level.
    /// - `Sandbox` is satisfied by `Sandbox` and `MicroVm`.
    /// - `MicroVm` is satisfied only by `MicroVm`. `Brokered` does **not**
    ///   satisfy `MicroVm` or `Sandbox`: a brokered channel provides host
    ///   mediation for side effects, not strong memory/execution isolation.
    /// - `Brokered` is satisfied only by `Brokered`: neither a sandbox nor a
    ///   microVM provides the host-mediated side-effect channel.
    #[must_use]
    pub const fn satisfies(self, required: Self) -> bool {
        matches!(
            (self, required),
            (_, Self::None)
                | (Self::Sandbox | Self::MicroVm, Self::Sandbox)
                | (Self::MicroVm, Self::MicroVm)
                | (Self::Brokered, Self::Brokered)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T03-17: a signature in the form signing produces is held as its 64
    /// bytes; any other text is kept as it came. Either way it reads back,
    /// prints and compares exactly as the text did; only the canonical
    /// form has bytes to verify (T01, strict).
    #[test]
    fn signature_hex_reads_back_exactly() {
        let canonical = "ab".repeat(64);
        let sig = SignatureHex::from(canonical.clone());
        assert!(matches!(sig.0, SignatureRepr::Bytes(_)));
        assert_eq!(sig, SignatureHex::from_bytes([0xab; 64]));
        let others = [
            "AB".repeat(64),
            format!(" {canonical} "),
            "ab".repeat(32),
            "ab".repeat(65),
            "not hex".to_owned(),
            String::new(),
        ];
        for text in std::iter::once(&canonical).chain(&others) {
            let sig: SignatureHex = serde_json::from_value(serde_json::json!(text)).unwrap();
            if text != &canonical {
                assert!(matches!(sig.0, SignatureRepr::Text(_)), "{text:?}");
            }
            assert_eq!(serde_json::to_value(&sig).unwrap(), serde_json::json!(text));
            assert_eq!(sig.to_string(), *text);
            assert_eq!(format!("{sig:?}"), format!("{text:?}"));
            assert_eq!(sig, text.as_str());
            assert_eq!(
                sig.canonical_bytes().is_some(),
                text == &canonical,
                "{text:?}"
            );
        }
        // Equal exactly when the texts are.
        assert_ne!(SignatureHex::from("AB".repeat(64)), sig);
        assert!(size_of::<CapabilitySignature>() <= 96);
    }

    fn file_capability(root: &str, access: FileAccess) -> Capability {
        Capability {
            id: CapabilityId::new(),
            resource: CapabilityResource::Files {
                root: PathBuf::from(root),
                access,
            },
            issued_to: "task".into(),
            issued_at: Utc::now(),
            expires_at: None,
            single_use: false,
            signature: None,
        }
    }

    #[test]
    fn file_scope_rejects_sibling_prefixes() {
        let (root, child, sibling, _, _) = test_paths();
        let capability = file_capability(root, FileAccess::Read);
        assert!(capability.permits_file(Path::new(child), FileAccess::Read));
        assert!(!capability.permits_file(Path::new(sibling), FileAccess::Read));
    }

    #[test]
    fn file_scope_normalizes_parent_components() {
        let (root, _, _, traversal, _) = test_paths();
        let capability = file_capability(root, FileAccess::Read);
        assert!(!capability.permits_file(Path::new(traversal), FileAccess::Read));
    }

    #[test]
    fn write_grant_does_not_imply_read() {
        let (root, _, _, _, file) = test_paths();
        let capability = file_capability(root, FileAccess::Write);
        assert!(!capability.permits_file(Path::new(file), FileAccess::Read));
    }

    #[test]
    fn future_issued_capability_is_not_active() {
        let (root, _, _, _, _) = test_paths();
        let mut capability = file_capability(root, FileAccess::Read);
        let now = Utc::now();
        capability.issued_at = now + chrono::Duration::hours(1);
        assert!(!capability.is_active_at(now));
        assert!(capability.is_active_at(now + chrono::Duration::hours(2)));
    }

    #[test]
    fn expired_capability_is_not_active() {
        let (root, _, _, _, _) = test_paths();
        let mut capability = file_capability(root, FileAccess::Read);
        let now = Utc::now();
        capability.issued_at = now - chrono::Duration::hours(2);
        capability.expires_at = Some(now - chrono::Duration::hours(1));
        assert!(!capability.is_active_at(now));
    }

    #[test]
    fn brokered_does_not_satisfy_strong_isolation() {
        assert!(!IsolationLevel::Brokered.satisfies(IsolationLevel::MicroVm));
        assert!(!IsolationLevel::Brokered.satisfies(IsolationLevel::Sandbox));
        assert!(IsolationLevel::Brokered.satisfies(IsolationLevel::Brokered));
        assert!(IsolationLevel::Brokered.satisfies(IsolationLevel::None));
    }

    #[test]
    fn satisfies_matrix_is_exact() {
        use IsolationLevel::{Brokered, MicroVm, None, Sandbox};
        let expectations = [
            (None, None, true),
            (None, Sandbox, false),
            (None, MicroVm, false),
            (None, Brokered, false),
            (Sandbox, None, true),
            (Sandbox, Sandbox, true),
            (Sandbox, MicroVm, false),
            (Sandbox, Brokered, false),
            (MicroVm, None, true),
            (MicroVm, Sandbox, true),
            (MicroVm, MicroVm, true),
            (MicroVm, Brokered, false),
            (Brokered, None, true),
            (Brokered, Sandbox, false),
            (Brokered, MicroVm, false),
            (Brokered, Brokered, true),
        ];
        for (provided, required, expected) in expectations {
            assert_eq!(
                provided.satisfies(required),
                expected,
                "{provided:?}.satisfies({required:?})"
            );
        }
    }

    /// Locks the declaration order so that inserting a variant (which would
    /// silently change the derived `Ord` used for sorting) fails loudly.
    #[test]
    fn isolation_level_declaration_order_is_locked() {
        assert_eq!(IsolationLevel::None as u8, 0);
        assert_eq!(IsolationLevel::Sandbox as u8, 1);
        assert_eq!(IsolationLevel::MicroVm as u8, 2);
        assert_eq!(IsolationLevel::Brokered as u8, 3);
    }

    #[test]
    fn capability_round_trips_as_json() {
        let capability = Capability {
            id: CapabilityId::new(),
            resource: CapabilityResource::Network {
                host: "api.example.com".into(),
                port: Some(443),
            },
            issued_to: "task".into(),
            issued_at: Utc::now(),
            expires_at: Some(Utc::now() + chrono::Duration::minutes(5)),
            single_use: true,
            signature: None,
        };
        let encoded = serde_json::to_string(&capability).expect("serialize capability");
        let decoded: Capability = serde_json::from_str(&encoded).expect("deserialize capability");
        assert_eq!(decoded, capability);
    }

    /// Adding `signature` must not break records written before it existed,
    /// and must not change what an unsigned capability serializes to — a store
    /// full of unsigned records has to survive the upgrade untouched.
    #[test]
    fn unsigned_capabilities_are_wire_compatible_in_both_directions() {
        let capability = file_capability("/work/project", FileAccess::Read);
        let encoded = serde_json::to_value(&capability).expect("serialize");
        assert!(
            encoded.get("signature").is_none(),
            "an unsigned capability must not emit a signature field: {encoded}"
        );

        // A record written by an older build (no `signature` key at all) still
        // parses, and parses as unsigned rather than as anything else.
        let legacy = serde_json::json!({
            "id": capability.id,
            "resource": { "type": "files", "root": "/work/project", "access": "read" },
            "issued_to": "task",
            "issued_at": capability.issued_at,
            "expires_at": null,
            "single_use": false,
        });
        let decoded: Capability = serde_json::from_value(legacy).expect("legacy record parses");
        assert_eq!(decoded.signature, None);
    }

    #[test]
    fn capability_rejects_unknown_fields() {
        // A camelCase typo of `expires_at` must now be rejected outright
        // instead of being silently dropped (which would leave `expires_at`
        // as `None`, i.e. a never-expiring grant — a fail-open widening).
        let capability = file_capability("/work/project", FileAccess::Read);
        let mut value = serde_json::to_value(&capability).expect("serialize capability");
        value.as_object_mut().expect("object").insert(
            "expiresAt".into(),
            serde_json::json!("2099-01-01T00:00:00Z"),
        );
        let decoded: Result<Capability, _> = serde_json::from_value(value);
        assert!(
            decoded.is_err(),
            "unknown field expiresAt must be rejected, got {decoded:?}"
        );
    }

    #[cfg(not(target_os = "windows"))]
    const fn test_paths() -> (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    ) {
        (
            "/work/project",
            "/work/project/src/lib.rs",
            "/work/project-evil/key",
            "/work/project/../secrets/token",
            "/work/project/file",
        )
    }

    #[cfg(target_os = "windows")]
    const fn test_paths() -> (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    ) {
        (
            r"C:\work\project",
            r"C:\work\project\src\lib.rs",
            r"C:\work\project-evil\key",
            r"C:\work\project\..\secrets\token",
            r"C:\work\project\file",
        )
    }
}
