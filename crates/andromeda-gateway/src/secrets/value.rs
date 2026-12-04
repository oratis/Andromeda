//! Secret values (T05 §4.2.1).
//!
//! A [`SecretValue`] is the one type that holds a provider key. It has no
//! `Serialize`, no `Display`, a redacting `Debug`, and clears its bytes on
//! drop. The only way to read the bytes is the crate-private
//! [`SecretValue::expose`]. Its callers: the file backend writing the value
//! file, the startup import comparing a mounted file with the stored value,
//! the upstream authentication header (T05-8) and the embedded-secret scan
//! (T05-3).

use std::fmt;

use serde::{Deserialize, Deserializer};
use thiserror::Error;
use zeroize::Zeroizing;

/// Longest accepted secret value in bytes.
pub const MAX_SECRET_BYTES: usize = 8192;

/// Why a candidate secret value was rejected.
///
/// Messages describe the rule, never the value: they end up in HTTP error
/// bodies and in the operator's terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InvalidSecretValue {
    #[error("the secret value is empty")]
    Empty,
    #[error("the secret value is longer than {MAX_SECRET_BYTES} bytes")]
    TooLong,
    #[error(
        "the secret value contains a byte outside visible ASCII (0x21-0x7E); spaces, tabs and \
         line breaks are not allowed"
    )]
    ForbiddenByte,
}

/// A provider key or other credential held by the trust kernel.
///
/// Values are 1–8192 bytes, each in `0x21..=0x7E`. The value is spliced into
/// an upstream request header, so this rule is also what prevents header
/// injection (T05 §4.2.1).
pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    /// Takes ownership of `bytes`, clearing them if they are rejected.
    ///
    /// # Errors
    /// Returns [`InvalidSecretValue`] for an empty value, one longer than
    /// [`MAX_SECRET_BYTES`], or one containing a byte outside `0x21..=0x7E`.
    pub fn new(bytes: Vec<u8>) -> Result<Self, InvalidSecretValue> {
        let bytes = Zeroizing::new(bytes);
        if bytes.is_empty() {
            return Err(InvalidSecretValue::Empty);
        }
        if bytes.len() > MAX_SECRET_BYTES {
            return Err(InvalidSecretValue::TooLong);
        }
        if !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte)) {
            return Err(InvalidSecretValue::ForbiddenByte);
        }
        Ok(Self(bytes))
    }

    /// The raw bytes. Crate-private on purpose (T05 §4.2.1).
    #[must_use]
    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretValue(<redacted>)")
    }
}

impl<'de> Deserialize<'de> for SecretValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = Zeroizing::new(String::deserialize(deserializer)?);
        Self::new(text.as_bytes().to_vec()).map_err(serde::de::Error::custom)
    }
}

/// Compile-time guarantee that [`SecretValue`] has no serialization or display
/// path (T05 §8). If someone adds `impl Serialize` or `impl Display`, the
/// method lookups below become ambiguous and the crate stops compiling.
#[allow(dead_code)]
mod no_output_paths {
    use super::SecretValue;

    trait AmbiguousIfSerialize<A> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIfSerialize<()> for T {}
    struct IsSerialize;
    impl<T: ?Sized + serde::Serialize> AmbiguousIfSerialize<IsSerialize> for T {}

    trait AmbiguousIfDisplay<A> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIfDisplay<()> for T {}
    struct IsDisplay;
    impl<T: ?Sized + std::fmt::Display> AmbiguousIfDisplay<IsDisplay> for T {}

    const _: fn() = || {
        <SecretValue as AmbiguousIfSerialize<_>>::check();
        <SecretValue as AmbiguousIfDisplay<_>>::check();
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANARY: &str = "sk-andromeda-canary-0123456789abcdef";

    #[test]
    fn visible_ascii_is_accepted() {
        let value = SecretValue::new(CANARY.as_bytes().to_vec()).expect("valid key");
        assert_eq!(value.expose(), CANARY.as_bytes());
        let all: Vec<u8> = (0x21..=0x7e).collect();
        SecretValue::new(all).expect("every visible ASCII byte");
        SecretValue::new(vec![b'x'; MAX_SECRET_BYTES]).expect("at the limit");
    }

    #[test]
    fn bytes_that_could_split_a_header_are_rejected() {
        for bad in [
            &b"sk-abc\r\nX-Injected: 1"[..],
            b"sk abc",
            b"sk-abc\n",
            b"sk-abc\t",
            b"\x00sk",
            b"sk-\x7f",
            "sk-é".as_bytes(),
        ] {
            assert_eq!(
                SecretValue::new(bad.to_vec()).unwrap_err(),
                InvalidSecretValue::ForbiddenByte,
                "{bad:?}"
            );
        }
        assert_eq!(
            SecretValue::new(Vec::new()).unwrap_err(),
            InvalidSecretValue::Empty
        );
        assert_eq!(
            SecretValue::new(vec![b'x'; MAX_SECRET_BYTES + 1]).unwrap_err(),
            InvalidSecretValue::TooLong
        );
    }

    #[test]
    fn debug_output_never_contains_the_value() {
        let value = SecretValue::new(CANARY.as_bytes().to_vec()).expect("valid key");
        let rendered = format!("{value:?} {:#?}", Some(&value));
        assert!(!rendered.contains(CANARY), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }

    #[test]
    fn rejection_messages_never_contain_the_value() {
        let bad = format!("{CANARY}\n");
        let error = serde_json::from_str::<SecretValue>(&serde_json::to_string(&bad).unwrap())
            .unwrap_err()
            .to_string();
        assert!(!error.contains(CANARY), "{error}");
        assert!(error.contains("visible ASCII"), "{error}");
    }

    #[test]
    fn deserializes_from_a_json_string_only() {
        let value: SecretValue =
            serde_json::from_str(&format!("\"{CANARY}\"")).expect("json string");
        assert_eq!(value.expose(), CANARY.as_bytes());
        assert!(serde_json::from_str::<SecretValue>("123").is_err());
        assert!(serde_json::from_str::<SecretValue>("\"\"").is_err());
    }
}
