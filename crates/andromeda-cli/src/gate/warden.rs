//! Warden's reading of a tool name (LISA `src/warden/classify.ts` at the
//! pinned commit, `nameTokens` and `categoryFromName`): the category an
//! unlisted tool's name implies (T11 §4.6). Third-party MCP tools and tools
//! the table does not list get it as their `ExternalCall` operation, so the
//! operations T02 treats specially (`purchase`, `credential`: `human_only`,
//! never covered by a grant) are the ones Warden names.
//!
//! The gate never sees an MCP tool's annotations (the hook carries the name
//! and the input), so this is Warden's reading without them:
//! - no `readOnlyHint`: a name that implies nothing is a `write`, never a
//!   `read`. With the hint Warden could say `read` where this says `write`.
//! - no `destructiveHint`: Warden turns a `read` or `write` into `delete`
//!   when a server declares it; this says `write`. The one way the gate is
//!   not the stricter: T02 treats both alike for an `ExternalCall` (both
//!   confirm, neither is `human_only` or kept from a grant), so the
//!   decision is the same.
//!
//! The vocabularies are LISA's, verbatim. The upgrade check (T11 §6)
//! compares this reading with LISA's own on `integrations/lisa/conformance/
//! upgrade/warden-names.json` (one name per word of every set below), and
//! these sets with the ones in LISA's built `classify.js`.

/// Words that name a credential (`CREDENTIAL_WORDS`).
const CREDENTIAL: &[&str] = &[
    "password",
    "passwd",
    "passcode",
    "passphrase",
    "credential",
    "secret",
    "token",
    "key",
    "apikey",
    "otp",
    "totp",
    "mfa",
    "login",
    "signin",
];

/// Words that make a credential noun harmless (`count_tokens`) (`MEASURE_WORDS`).
const MEASURE: &[&str] = &["count", "estimate"];

/// Words that move money (`PURCHASE_WORDS`).
const PURCHASE: &[&str] = &[
    "pay",
    "payment",
    "purchase",
    "buy",
    "order",
    "checkout",
    "charge",
    "transfer",
    "refund",
    "subscribe",
    "subscription",
    "donate",
    "withdraw",
    "deposit",
];

/// Words that remove something (`DELETE_WORDS`).
const DELETE: &[&str] = &[
    "delete",
    "remove",
    "destroy",
    "drop",
    "purge",
    "trash",
    "erase",
    "wipe",
    "clear",
    "truncate",
    "revoke",
    "uninstall",
    "unlink",
];

/// Words that send a message to someone (`SEND_WORDS`).
const SEND: &[&str] = &["send", "reply", "forward", "invite", "notify", "sms", "dm"];

/// Words that publish (`PUBLISH_WORDS`).
const PUBLISH: &[&str] = &[
    "post", "publish", "tweet", "share", "merge", "release", "announce",
];

/// The name's words, lower-cased: `sendMessage`, `create_payment`,
/// `HTMLParser` → `["send", "message"]`, `["create", "payment"]`,
/// `["html", "parser"]` (`nameTokens`).
pub(crate) fn name_tokens(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    // `([a-z0-9])([A-Z])` → `$1 $2`.
    let mut camel = Vec::with_capacity(chars.len() * 2);
    for (index, &c) in chars.iter().enumerate() {
        if index > 0
            && c.is_ascii_uppercase()
            && (chars[index - 1].is_ascii_lowercase() || chars[index - 1].is_ascii_digit())
        {
            camel.push(' ');
        }
        camel.push(c);
    }
    // `([A-Z]+)([A-Z][a-z])` → `$1 $2`.
    let mut split = String::with_capacity(camel.len() * 2);
    for (index, &c) in camel.iter().enumerate() {
        if index > 0
            && c.is_ascii_uppercase()
            && camel[index - 1].is_ascii_uppercase()
            && camel.get(index + 1).is_some_and(char::is_ascii_lowercase)
        {
            split.push(' ');
        }
        split.push(c);
    }
    split
        .to_lowercase()
        .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A token and its singular form (`orders` → `order`) (`forms`).
fn forms(token: &str) -> impl Iterator<Item = &str> {
    let singular = (token.len() > 3 && token.ends_with('s')).then(|| &token[..token.len() - 1]);
    std::iter::once(token).chain(singular)
}

fn has_any(tokens: &[String], vocabulary: &[&str]) -> bool {
    tokens
        .iter()
        .any(|token| forms(token).any(|form| vocabulary.contains(&form)))
}

/// The category Warden's name reading gives a tool that claims nothing
/// (`categoryFromName(name, false) ?? "write"`): `credential`, `purchase`,
/// `delete`, `send`, `publish` or `write`.
pub(crate) fn category(name: &str) -> &'static str {
    let tokens = name_tokens(name);
    if has_any(&tokens, CREDENTIAL) && !has_any(&tokens, MEASURE) {
        "credential"
    } else if has_any(&tokens, PURCHASE) {
        "purchase"
    } else if has_any(&tokens, DELETE) {
        "delete"
    } else if has_any(&tokens, SEND) {
        "send"
    } else if has_any(&tokens, PUBLISH) {
        "publish"
    } else {
        // A mutating verb (`MUTATE_WORDS`) or none: a write either way, so
        // that list is not needed here.
        "write"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_split_as_lisa_splits_them() {
        for (name, tokens) in [
            ("sendMessage", &["send", "message"][..]),
            ("create_payment", &["create", "payment"]),
            ("mcp-x.runSQL", &["mcp", "x", "run", "sql"]),
            ("HTMLParser", &["html", "parser"]),
            ("getV2Items", &["get", "v2", "items"]),
            ("ABcDEf", &["a", "bc", "d", "ef"]),
            ("__", &[]),
        ] {
            assert_eq!(name_tokens(name), tokens, "{name}");
        }
    }

    /// The snapshot LISA's own classifier is checked against in the upgrade
    /// check (T11 §6): this port reads every name the same way.
    #[test]
    fn the_port_agrees_with_lisas_snapshot() {
        let snapshot: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../integrations/lisa/conformance/upgrade/warden-names.json"
        ))
        .unwrap();
        // Third-party MCP tools (`mcp__server__<name>`, no annotations) and
        // tools LISA's table does not list: the same reading.
        for section in ["mcp", "unknown"] {
            let names = snapshot[section].as_object().unwrap();
            assert!(names.len() >= 5, "{section}");
            for (name, expected) in names {
                assert_eq!(
                    category(name),
                    expected.as_str().unwrap(),
                    "{section} {name}"
                );
            }
        }
    }
}
