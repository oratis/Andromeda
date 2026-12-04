//! Deterministic encodings shared by every Andromeda signature scheme.
//!
//! [`crate::capability_signing`] uses canonical JSON for the signed message
//! and hexadecimal text for its wire representation. These encodings are part
//! of the v1 signing contract.
//!
//! Neither encoder is cryptographic on its own; they only remove ambiguity.

// Serde otherwise ignores extra fields on an internally tagged unit variant.
pub(crate) fn empty_variant<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<(), D::Error> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}
    <Empty as serde::Deserialize>::deserialize(deserializer).map(|_| ())
}

// Named Serde structs also accept positional arrays by default. JSON wire
// records require an object, with duplicate and unknown fields checked by T.
pub(crate) fn object<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: serde::Deserialize<'de>> serde::de::Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object(std::marker::PhantomData))
}

// Keep the field list shared between the public value and its checked wire
// decoder. Callers constructing values directly can run the same checks.
macro_rules! contract {
    ($(#[$meta:meta])* $name:ident { $( $(#[$field_meta:meta])* $field:ident: $ty:ty ),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
        pub struct $name { $( pub $field: $ty ),* }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire { $( $(#[$field_meta])* $field: $ty ),* }
                let Wire { $( $field ),* } = $crate::encoding::object(d)?;
                let value = Self { $( $field ),* };
                value.validate_wire().map_err(serde::de::Error::custom)?;
                Ok(value)
            }
        }
    };
}

pub(crate) use contract;

pub(crate) fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Lowercase hex, the workspace's single encoding for opaque byte strings.
///
/// Keys, signatures, and digests are hex everywhere in this repository
/// (`ArtifactPin.sha256`, `ManifestSignature.sig`, verifying keys, the `taskd`
/// API token). Deliberately not base64: one encoding for one job means a
/// reader never has to ask which is in play, and it keeps a base64 crate out
/// of the dependency graph.
pub mod hex {
    use std::fmt::Write as _;

    /// A hex string that could not be decoded.
    ///
    /// The message is the bare reason ("odd number of hex digits"), with no
    /// "invalid hex" prefix: callers wrap this in their own error, and a prefix
    /// here would show up doubled in the final message.
    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    #[error("{reason}")]
    pub struct HexError {
        reason: String,
    }

    impl HexError {
        fn new(reason: impl Into<String>) -> Self {
            Self {
                reason: reason.into(),
            }
        }
    }

    /// Lowercase-hex encodes `bytes`.
    #[must_use]
    pub fn encode(bytes: &[u8]) -> String {
        let mut hex = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            // Writing to a String is infallible.
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    /// Decodes an even-length hex string, ignoring surrounding whitespace.
    ///
    /// Accepts either case on input; [`encode`] only ever emits lowercase.
    ///
    /// # Errors
    /// Returns [`HexError`] when the input has an odd number of digits or
    /// contains a character that is not a hex digit.
    pub fn decode(input: &str) -> Result<Vec<u8>, HexError> {
        let input = input.trim();
        if !input.len().is_multiple_of(2) {
            return Err(HexError::new("odd number of hex digits"));
        }
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        let mut index = 0;
        while index < bytes.len() {
            let high = digit(bytes[index])?;
            let low = digit(bytes[index + 1])?;
            out.push((high << 4) | low);
            index += 2;
        }
        Ok(out)
    }

    fn digit(character: u8) -> Result<u8, HexError> {
        match character {
            b'0'..=b'9' => Ok(character - b'0'),
            b'a'..=b'f' => Ok(character - b'a' + 10),
            b'A'..=b'F' => Ok(character - b'A' + 10),
            other => Err(HexError::new(format!(
                "invalid hex digit '{}'",
                char::from(other)
            ))),
        }
    }
}

/// Canonical JSON: the byte string a signature actually covers.
///
/// Rules, and the reason each exists:
///
/// - **Object keys sorted** by Unicode scalar value, so a re-serialization that
///   happens to emit fields in another order still verifies.
/// - **Compact output** (no insignificant whitespace), so pretty-printing a
///   file on disk does not invalidate its signature.
/// - **Arrays keep their order**, because array order is semantic.
/// - **Scalars use `serde_json`'s own encoding**, which already escapes strings
///   deterministically. Callers must not put floats in a signed structure; no
///   Andromeda signed type has one.
///
/// Signers are expected to serialize the *typed* model rather than reuse the
/// bytes they parsed, so "field omitted" and "field written as `null`" cannot
/// produce two different messages for one logical value.
pub mod canonical_json {
    use std::fmt::Write as _;

    /// Serializes `value` as canonical JSON into a new `String`.
    #[must_use]
    pub fn to_string(value: &serde_json::Value) -> String {
        let mut out = String::new();
        write(value, &mut out);
        out
    }

    /// Recursively writes `value` as canonical JSON with sorted object keys.
    pub fn write(value: &serde_json::Value, out: &mut String) {
        match value {
            serde_json::Value::Object(map) => {
                out.push('{');
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort_unstable();
                for (index, key) in keys.into_iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_string(key, out);
                    out.push(':');
                    write(&map[key], out);
                }
                out.push('}');
            }
            serde_json::Value::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write(item, out);
                }
                out.push(']');
            }
            // Scalars: `Value`'s Display is compact JSON with correct escaping.
            scalar => {
                let _ = write!(out, "{scalar}");
            }
        }
    }

    /// Writes `text` as a JSON string literal (quoted and escaped).
    fn write_string(text: &str, out: &mut String) {
        let _ = write!(out, "{}", serde_json::Value::String(text.to_owned()));
    }
}

// v2 scalar enum fields have one JSON representation: a string. Serde's
// externally tagged unit enums additionally accept objects like {"apt":null}.
macro_rules! string_enum {
    ($(#[$attr:meta])* pub enum $name:ident { $($variant:ident => $tag:literal),+ $(,)? }) => {
        $(#[$attr])*
        #[derive(serde::Serialize, serde::Deserialize)]
        #[serde(try_from = "String")]
        pub enum $name {
            $(#[serde(rename = $tag)] $variant),+
        }

        impl TryFrom<String> for $name {
            type Error = serde::de::value::Error;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                match value.as_str() {
                    $($tag => Ok(Self::$variant),)+
                    other => Err(serde::de::Error::unknown_variant(other, &[$($tag),+])),
                }
            }
        }
    }
}
pub(crate) use string_enum;

// Keep named contract fields on both sides of the wire. Serde's derived
// struct deserializer otherwise also accepts arrays of positional values.
macro_rules! wire_object {
    ($(#[$doc:meta])* pub struct $name:ident {
        $($(#[$attr:meta])* pub $field:ident: $typ:ty),* $(,)?
    }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
        pub struct $name {
            $(pub $field: $typ),*
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct Object;
                impl<'de> serde::de::Visitor<'de> for Object {
                    type Value = $name;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str(concat!("a ", stringify!($name), " object"))
                    }
                    fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<$name, M::Error> {
                        #[derive(serde::Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct Fields { $($(#[$attr])* $field: $typ),* }
                        let fields = Fields::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                        Ok($name { $($field: fields.$field),* })
                    }
                }
                deserializer.deserialize_map(Object)
            }
        }
    };
}
pub(crate) use wire_object;

#[cfg(test)]
mod tests {
    use super::{canonical_json, hex};

    #[test]
    fn hex_round_trips_and_rejects_bad_input() {
        let bytes = [0x00u8, 0x0f, 0xa5, 0xff];
        assert_eq!(hex::encode(&bytes), "000fa5ff");
        assert_eq!(hex::decode("000fA5ff").unwrap(), bytes);
        assert_eq!(hex::decode("  000fa5ff \n").unwrap(), bytes);
        assert!(hex::decode("abc").is_err()); // odd length
        assert!(hex::decode("zz").is_err()); // non-hex digit
        assert_eq!(hex::encode(&[]), "");
        assert_eq!(hex::decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn object_keys_are_sorted_regardless_of_input_order() {
        let a: serde_json::Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let b: serde_json::Value = serde_json::from_str(r#"{"a":2,"b":1}"#).unwrap();
        assert_eq!(canonical_json::to_string(&a), r#"{"a":2,"b":1}"#);
        assert_eq!(canonical_json::to_string(&a), canonical_json::to_string(&b));
    }

    #[test]
    fn array_order_is_preserved() {
        let value: serde_json::Value = serde_json::from_str("[3,1,2]").unwrap();
        assert_eq!(canonical_json::to_string(&value), "[3,1,2]");
    }

    #[test]
    fn whitespace_and_nesting_do_not_change_the_bytes() {
        let pretty: serde_json::Value = serde_json::from_str(
            "{\n  \"outer\": {\n    \"z\": [1, {\"y\": null, \"x\": true}]\n  }\n}",
        )
        .unwrap();
        assert_eq!(
            canonical_json::to_string(&pretty),
            r#"{"outer":{"z":[1,{"x":true,"y":null}]}}"#
        );
    }

    #[test]
    fn strings_are_escaped_not_copied_raw() {
        let value = serde_json::json!({ "quote\"key": "line\nbreak" });
        assert_eq!(
            canonical_json::to_string(&value),
            r#"{"quote\"key":"line\nbreak"}"#
        );
    }
}
