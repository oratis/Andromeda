//! HTTP/1.1 framing for the control-interface client (T10 §4.2).
//!
//! Moved from `taskd.rs` so the UNIX-socket transport and the v0.1 TCP
//! compatibility transport share one parser. The CLI deliberately has no HTTP
//! client crate (00 §8): the control interface is small, bounded, and spoken
//! over a local socket with `Connection: close`, so a blocking parser over
//! `std` costs no dependency.

use std::fmt::Write as _;

/// Ceiling on a single buffered response, so a wedged or hostile peer cannot
/// exhaust memory (T10 §4.10).
pub(crate) const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

/// One parsed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    /// Header names lowercased, values trimmed, in arrival order.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl HttpResponse {
    /// The first value of `name` (lowercase).
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// The parsed header block of a response, before its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResponseHead {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) content_length: Option<usize>,
    pub(crate) chunked: bool,
}

/// Builds the request head. `authorization` is `Some` only on the v0.1 TCP
/// transport; on the UNIX socket the peer's credentials identify the caller
/// and no token is sent (T10 §4.2).
pub(crate) fn request_head(
    method: &str,
    target: &str,
    host: &str,
    authorization: Option<&str>,
    body_len: Option<usize>,
) -> String {
    let mut head = format!(
        "{method} {target} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: andromeda-cli/{version}\r\n\
         Accept: application/json\r\n",
        version = env!("CARGO_PKG_VERSION"),
    );
    if let Some(token) = authorization {
        write!(head, "Authorization: Bearer {token}\r\n").expect("writing to a String succeeds");
    }
    if let Some(length) = body_len {
        head.push_str("Content-Type: application/json\r\n");
        write!(head, "Content-Length: {length}\r\n").expect("writing to a String succeeds");
    }
    head.push_str("Connection: close\r\n\r\n");
    head
}

/// Parses the header block at the start of `raw`; returns it and the offset
/// of the first body byte.
pub(crate) fn parse_head(raw: &[u8]) -> Result<(ResponseHead, usize), String> {
    let separator = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| {
            if raw.is_empty() {
                "the daemon closed the connection without answering".to_owned()
            } else {
                "the daemon sent no complete HTTP header block".to_owned()
            }
        })?;
    let head = std::str::from_utf8(&raw[..separator])
        .map_err(|error| format!("the daemon sent a non-UTF-8 response header: {error}"))?;

    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = parse_status_line(status_line)
        .ok_or_else(|| format!("the daemon sent an unparsable status line {status_line:?}"))?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_owned();
        if name == "content-length" {
            // RFC 9112 §6.3: an invalid or conflicting length is an error.
            for part in value.split(',') {
                let part = part.trim();
                let length = Some(part)
                    .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|text| text.parse::<usize>().ok())
                    .ok_or_else(|| {
                        format!("the daemon sent an invalid Content-Length {value:?}")
                    })?;
                if content_length.is_some_and(|known| known != length) {
                    return Err("the daemon sent conflicting Content-Length values".to_owned());
                }
                content_length = Some(length);
            }
        } else if name == "transfer-encoding" {
            chunked = value
                .to_ascii_lowercase()
                .split(',')
                .any(|encoding| encoding.trim() == "chunked");
        }
        headers.push((name, value));
    }
    Ok((
        ResponseHead {
            status,
            headers,
            content_length,
            chunked,
        },
        separator + 4,
    ))
}

/// `HTTP/1.x NNN reason`, with a three-digit status in 100..=599.
fn parse_status_line(line: &str) -> Option<u16> {
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))?;
    let code = rest.get(..3)?;
    if !code.bytes().all(|byte| byte.is_ascii_digit())
        || rest.len() > 3 && !rest[3..].starts_with(' ')
    {
        return None;
    }
    code.parse::<u16>()
        .ok()
        .filter(|status| (100..=599).contains(status))
}

/// Parses a complete HTTP/1.1 response read until EOF.
///
/// `Connection: close` is sent on every request, so the peer ends the body by
/// closing; `Content-Length` and `Transfer-Encoding: chunked` are still
/// honoured because the daemon, not this client, decides which to use.
pub(crate) fn parse_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let (head, offset) = parse_head(raw)?;
    let rest = &raw[offset..];
    let body = if head.chunked {
        decode_chunked(rest)?
    } else if let Some(length) = head.content_length {
        if rest.len() < length {
            return Err(format!(
                "the daemon announced {length} body bytes but the connection ended after {}",
                rest.len()
            ));
        }
        rest[..length].to_vec()
    } else {
        rest.to_vec()
    };
    Ok(HttpResponse {
        status: head.status,
        headers: head.headers,
        body,
    })
}

/// Decodes a complete `Transfer-Encoding: chunked` body.
pub(crate) fn decode_chunked(mut rest: &[u8]) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let end = rest
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| {
                "the daemon sent a chunked body with an unterminated size line".to_owned()
            })?;
        let size = chunk_size(&rest[..end])?;
        rest = &rest[end + 2..];
        if size == 0 {
            return Ok(body);
        }
        // `chunk_size` caps `size` at MAX_RESPONSE_BYTES, so this cannot overflow.
        let framed = size + 2;
        if rest.len() < framed {
            return Err("the daemon sent a chunked body that ends mid-chunk".to_owned());
        }
        if &rest[size..framed] != b"\r\n" {
            return Err("the daemon sent a chunk that is not followed by CRLF".to_owned());
        }
        body.extend_from_slice(&rest[..size]);
        rest = &rest[framed..];
    }
}

/// Parses one chunk-size line (without its CRLF). Chunk extensions
/// (`1a;name=value`) are legal and carry nothing we use.
pub(crate) fn chunk_size(line: &[u8]) -> Result<usize, String> {
    let header = std::str::from_utf8(line)
        .map_err(|_| "the daemon sent a non-ASCII chunk size".to_owned())?;
    let size_text = header.split(';').next().unwrap_or_default().trim();
    let size = usize::from_str_radix(size_text, 16).map_err(|error| {
        format!("the daemon sent an unusable chunk size {size_text:?}: {error}")
    })?;
    // A hostile peer must get an error, not an arithmetic overflow or an
    // allocation: no single chunk may exceed the whole-response limit.
    if u64::try_from(size).map_or(true, |size| size > MAX_RESPONSE_BYTES) {
        return Err(format!(
            "the daemon sent a chunk size {size_text:?} above the {MAX_RESPONSE_BYTES}-byte response limit"
        ));
    }
    Ok(size)
}

/// Rejects a request target that could smuggle a second request line.
///
/// # Errors
/// Returns the reason when `path` is not absolute or contains a byte outside
/// visible ASCII.
pub(crate) fn validate_path(path: &str) -> Result<(), String> {
    if path.starts_with('/') && path.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Ok(());
    }
    Err(format!(
        "refusing to request {path:?}: not a plain absolute request target"
    ))
}

/// Appends a query string with every value percent-encoded, so a value can
/// never add a parameter, a path segment or a second request line (T10 §4.2).
/// Pairs with a `None` value are left out.
pub(crate) fn with_query(path: &str, pairs: &[(&str, Option<&str>)]) -> String {
    let mut target = path.to_owned();
    let mut separator = if path.contains('?') { '&' } else { '?' };
    for (key, value) in pairs {
        let Some(value) = value else {
            continue;
        };
        target.push(separator);
        separator = '&';
        target.push_str(&percent_encode(key));
        target.push('=');
        target.push_str(&percent_encode(value));
    }
    target
}

/// RFC 3986 unreserved characters pass; every other byte becomes `%XX`.
pub(crate) fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            write!(out, "%{byte:02X}").expect("writing to a String succeeds");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses_are_parsed_with_a_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Andromeda-API-Version: 2\r\nContent-Length: 9\r\n\r\n{\"a\": 1}\n";
        let response = parse_response(raw).expect("parse");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"{\"a\": 1}\n");
        assert_eq!(response.header("x-andromeda-api-version"), Some("2"));
        assert_eq!(response.header("content-type"), Some("application/json"));
    }

    #[test]
    fn responses_are_parsed_when_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n4;x=y\r\n: 1}\r\n0\r\n\r\n";
        let response = parse_response(raw).expect("parse");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"{\"a\": 1}");
    }

    #[test]
    fn hostile_chunk_sizes_are_errors_not_panics() {
        for line in [&b"ffffffffffffffff"[..], b"10000000000000000", b"4000001"] {
            assert!(chunk_size(line).is_err(), "{line:?}");
        }
        assert_eq!(chunk_size(b"4000000").unwrap(), 64 * 1024 * 1024);
        for body in [
            &b"ffffffffffffffff\r\nabc"[..],
            b"fffffffffffffffe\r\nabc",
            b"3\r\nabcXY0\r\n\r\n",
        ] {
            assert!(decode_chunked(body).is_err(), "{body:?}");
        }
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc";
        assert!(parse_response(raw).is_err());
    }

    #[test]
    fn a_truncated_response_is_an_error_rather_than_a_short_read() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{\"a\": 1}";
        let error = parse_response(raw).expect_err("truncation must be detected");
        assert!(error.contains("40 body bytes"), "{error}");

        let error = parse_response(b"").expect_err("empty must be detected");
        assert!(error.contains("without answering"), "{error}");

        let error =
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nabc")
                .expect_err("mid-chunk");
        assert!(error.contains("mid-chunk"), "{error}");
    }

    /// Review of #111: only real HTTP/1.x status lines and lengths pass.
    #[test]
    fn status_lines_and_lengths_are_parsed_strictly() {
        for bad in [
            &b"SSH-2.0 200 hi\r\n\r\n"[..],
            b"HTTP/1.1 0 Zero\r\n\r\n",
            b"HTTP/1.1 20 Short\r\n\r\n",
            b"HTTP/1.1 2000 Long\r\n\r\n",
            b"HTTP/1.1 600 Out\r\n\r\n",
            b"HTTP/2 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: ten\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2, 3\r\n\r\nabc",
        ] {
            assert!(
                parse_response(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        for good in [
            &b"HTTP/1.1 204 No Content\r\n\r\n"[..],
            b"HTTP/1.0 200\r\nContent-Length: 2, 2\r\n\r\nok",
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        ] {
            assert!(
                parse_response(good).is_ok(),
                "{}",
                String::from_utf8_lossy(good)
            );
        }
    }

    #[test]
    fn a_request_target_may_not_smuggle_a_second_request() {
        assert!(validate_path("/v1/tasks").is_ok());
        assert!(validate_path("/v1/tasks?events=50").is_ok());
        for bad in [
            "v1/tasks",
            "/v1/tasks HTTP/1.1\r\nX: y",
            "/v1/ tasks",
            "/v2/é",
        ] {
            assert!(validate_path(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn query_values_are_encoded_and_cannot_escape() {
        assert_eq!(
            with_query(
                "/v2/audit",
                &[
                    ("kind", Some("call.*")),
                    ("after_seq", Some("17")),
                    ("session", None)
                ]
            ),
            "/v2/audit?kind=call.%2A&after_seq=17"
        );
        let hostile = with_query(
            "/v2/approvals",
            &[("state", Some("pending&x=1 HTTP/1.1\r\nHost: evil"))],
        );
        assert_eq!(
            hostile,
            "/v2/approvals?state=pending%26x%3D1%20HTTP%2F1.1%0D%0AHost%3A%20evil"
        );
        assert!(validate_path(&hostile).is_ok());
        assert_eq!(
            with_query("/v2/x?a=1", &[("b", Some("2"))]),
            "/v2/x?a=1&b=2"
        );
        assert_eq!(percent_encode("é"), "%C3%A9");
    }

    #[test]
    fn the_request_head_carries_a_token_only_when_asked() {
        let head = request_head("PUT", "/v2/secrets/x", "localhost", None, Some(12));
        assert!(head.starts_with("PUT /v2/secrets/x HTTP/1.1\r\nHost: localhost\r\n"));
        assert!(head.contains("User-Agent: andromeda-cli/"));
        assert!(head.contains("Content-Length: 12\r\n"));
        assert!(head.ends_with("Connection: close\r\n\r\n"));
        assert!(!head.to_ascii_lowercase().contains("authorization"));
        let tcp = request_head("GET", "/v1/tasks", "127.0.0.1:7777", Some("t0ken"), None);
        assert!(tcp.contains("Authorization: Bearer t0ken\r\n"));
        assert!(!tcp.contains("Content-Length"));
    }
}
