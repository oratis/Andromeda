//! JSON-RPC 2.0 framing and MCP protocol constants (T09 §4.1).

use serde_json::{Value, json};

/// Protocol versions this server speaks, newest first.
pub const PROTOCOL_VERSIONS: [&str; 2] = ["2025-06-18", "2025-03-26"];

/// The version to answer with: the client's when supported, else the newest.
#[must_use]
pub fn negotiate(requested: Option<&str>) -> &'static str {
    PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|version| Some(*version) == requested)
        .unwrap_or(PROTOCOL_VERSIONS[0])
}

pub(crate) const PARSE_ERROR: i64 = -32700;
pub(crate) const INVALID_REQUEST: i64 = -32600;
pub(crate) const METHOD_NOT_FOUND: i64 = -32601;
pub(crate) const INVALID_PARAMS: i64 = -32602;
pub(crate) const INTERNAL_ERROR: i64 = -32603;
/// Server-defined: a request other than `initialize` or `ping` came first.
pub(crate) const NOT_INITIALIZED: i64 = -32002;

/// The [`crate::ApiError::code`] for a daemon that could not be reached at
/// all, the one failure that is safe to retry.
pub(crate) const UNREACHABLE: &str = "andromedad_unreachable";

/// One incoming message.
#[derive(Debug, PartialEq)]
pub(crate) enum Incoming {
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    Notification {
        method: String,
        params: Value,
    },
    /// A line that cannot be a message; answered with this error.
    Invalid {
        id: Value,
        code: i64,
        message: String,
    },
    /// A JSON-RPC response (`result` or `error`, no `method`): never
    /// answered (JSON-RPC 2.0 §5), so it is ignored.
    Response,
}

/// Parses one line (bytes: invalid UTF-8 is a parse error, -32700).
///
/// Messages are read leniently as JSON values, not as types that refuse
/// unknown fields: MCP lets clients add fields such as `_meta`. Each tool
/// checks its own arguments against its input schema.
pub(crate) fn parse(line: &[u8]) -> Incoming {
    let value: Value = match serde_json::from_slice(line) {
        Ok(value) => value,
        Err(error) => {
            return Incoming::Invalid {
                id: Value::Null,
                code: PARSE_ERROR,
                message: format!("parse error: {error}"),
            };
        }
    };
    if value.is_array() {
        return Incoming::Invalid {
            id: Value::Null,
            code: INVALID_REQUEST,
            message: "batch requests are not supported".to_owned(),
        };
    }
    let Some(object) = value.as_object() else {
        return Incoming::Invalid {
            id: Value::Null,
            code: INVALID_REQUEST,
            message: "a message must be a JSON object".to_owned(),
        };
    };
    if !object.contains_key("method")
        && (object.contains_key("result") || object.contains_key("error"))
    {
        return Incoming::Response;
    }
    let id = object.get("id").cloned();
    let valid_id = id
        .as_ref()
        .is_none_or(|id| id.is_string() || id.is_i64() || id.is_u64());
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        return Incoming::Invalid {
            id: id.filter(|_| valid_id).unwrap_or(Value::Null),
            code: INVALID_REQUEST,
            message: "a request needs a method".to_owned(),
        };
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || !valid_id {
        return Incoming::Invalid {
            id: id.filter(|_| valid_id).unwrap_or(Value::Null),
            code: INVALID_REQUEST,
            message: "not a JSON-RPC 2.0 message".to_owned(),
        };
    }
    let params = object.get("params").cloned().unwrap_or(json!({}));
    match id {
        Some(id) => Incoming::Request {
            id,
            method: method.to_owned(),
            params,
        },
        None => Incoming::Notification {
            method: method.to_owned(),
            params,
        },
    }
}

pub(crate) fn result(id: &Value, result: &Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

pub(crate) fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_negotiated_as_documented() {
        assert_eq!(negotiate(Some("2025-06-18")), "2025-06-18");
        assert_eq!(negotiate(Some("2025-03-26")), "2025-03-26");
        assert_eq!(negotiate(Some("2024-11-05")), "2025-06-18");
        assert_eq!(negotiate(None), "2025-06-18");
    }

    #[test]
    fn responses_are_ignored_and_bad_utf8_is_a_parse_error() {
        assert_eq!(
            parse(br#"{"jsonrpc":"2.0","id":3,"result":{}}"#),
            Incoming::Response
        );
        assert_eq!(
            parse(br#"{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"x"}}"#),
            Incoming::Response
        );
        assert!(matches!(
            parse(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"p\xffing\"}"),
            Incoming::Invalid {
                code: PARSE_ERROR,
                ..
            }
        ));
    }

    #[test]
    fn lines_are_classified() {
        assert!(matches!(
            parse(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#),
            Incoming::Request { method, .. } if method == "ping"
        ));
        assert!(matches!(
            parse(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
            Incoming::Notification { .. }
        ));
        for (line, code) in [
            ("{not json", PARSE_ERROR),
            (
                r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
                INVALID_REQUEST,
            ),
            ("42", INVALID_REQUEST),
            (r#"{"jsonrpc":"2.0","id":1}"#, INVALID_REQUEST),
            (
                r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
                INVALID_REQUEST,
            ),
            (
                r#"{"jsonrpc":"2.0","id":{"x":1},"method":"ping"}"#,
                INVALID_REQUEST,
            ),
        ] {
            assert!(
                matches!(parse(line.as_bytes()), Incoming::Invalid { code: found, .. } if found == code),
                "{line}"
            );
        }
    }
}
