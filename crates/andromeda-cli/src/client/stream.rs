//! Long polling and incremental NDJSON reading (T10 §4.2, T10-2).
//!
//! - [`Client::long_poll`] adds `wait_seconds` (capped at 25: the daemon's
//!   per-connection read timeout is 30 s, 00 §4.3) and allows the read to
//!   take `wait + 5` seconds.
//! - [`Client::stream`] reads an `application/x-ndjson` response as it
//!   arrives, decoding `Transfer-Encoding: chunked` incrementally, and yields
//!   one JSON value per line. A stream that stays silent for 120 s is broken
//!   off; one that ends without its terminating chunk is reported as
//!   interrupted, never as a clean end.

use std::io::{BufRead as _, BufReader, Read};
use std::time::Duration;

use serde_json::Value;

use super::http::{chunk_size, parse_head, parse_response};
use super::{Client, ClientError, Method};

/// The daemon answers a long poll within this many seconds at most.
pub(crate) const MAX_WAIT_SECONDS: u64 = 25;
/// Extra read time on top of the requested wait.
const WAIT_SLACK: Duration = Duration::from_secs(5);
/// A stream with no data for this long is broken off.
pub(crate) const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Longest accepted NDJSON line.
pub(crate) const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;
/// Longest accepted response header block.
const MAX_HEAD_BYTES: usize = 64 * 1024;

impl Client {
    /// `GET path` with `wait_seconds = min(wait, 25)`, waiting up to
    /// `wait + 5` seconds for the answer.
    ///
    /// # Errors
    /// As [`Client::send`]. A daemon restart during the wait surfaces as an
    /// unreachable or transport error; callers that poll in a loop treat it
    /// as "no change" and reconnect (T10 §4.10).
    pub(crate) fn long_poll(&self, path: &str, wait: Duration) -> Result<Value, ClientError> {
        let seconds = wait.as_secs().min(MAX_WAIT_SECONDS);
        let seconds_text = seconds.to_string();
        let target = super::http::with_query(path, &[("wait_seconds", Some(&seconds_text))]);
        let response = self.exchange(
            Method::Get,
            &target,
            None,
            Some(Duration::from_secs(seconds) + WAIT_SLACK),
        )?;
        self.interpret(Method::Get, &target, &response)
    }

    /// Sends a request whose response is NDJSON and returns an iterator over
    /// its lines.
    ///
    /// # Errors
    /// Returns the same errors as [`Client::send`] for the connection, the
    /// header block, the API version, or a non-2xx status (whose body is read
    /// whole and reported). Errors after the header block come from the
    /// iterator.
    pub(crate) fn stream(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<NdjsonStream, ClientError> {
        let raw = self.open_request(method, path, body, Some(STREAM_IDLE_TIMEOUT))?;
        let mut reader = BufReader::new(raw);
        let mut head_bytes = Vec::new();
        loop {
            let read = reader
                .read_until(b'\n', &mut head_bytes)
                .map_err(|source| self.io_error("read the response from", source))?;
            if read == 0 || head_bytes.ends_with(b"\r\n\r\n") {
                break;
            }
            if head_bytes.len() > MAX_HEAD_BYTES {
                return Err(ClientError::Response(format!(
                    "{} sent a response header block larger than 64 KiB",
                    self.target()
                )));
            }
        }
        let (head, _) = parse_head(&head_bytes).map_err(ClientError::Response)?;
        self.check_version(path, header(&head.headers, "x-andromeda-api-version"))?;
        if !(200..300).contains(&head.status) {
            let mut rest = Vec::new();
            reader
                .take(super::http::MAX_RESPONSE_BYTES)
                .read_to_end(&mut rest)
                .map_err(|source| self.io_error("read the response from", source))?;
            let mut whole = head_bytes;
            whole.extend_from_slice(&rest);
            let response = parse_response(&whole).map_err(ClientError::Response)?;
            return Err(self
                .interpret(method, path, &response)
                .expect_err("a non-2xx status is an error"));
        }
        let mode = if head.chunked {
            BodyMode::Chunked {
                remaining: 0,
                done: false,
            }
        } else if let Some(length) = head.content_length {
            BodyMode::Length(length)
        } else {
            BodyMode::UntilClose
        };
        Ok(NdjsonStream {
            lines: BufReader::new(BodyReader {
                inner: reader,
                mode,
            }),
            target: self.target(),
            finished: false,
        })
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

enum BodyMode {
    Chunked { remaining: usize, done: bool },
    Length(usize),
    UntilClose,
}

/// Decodes the response body incrementally.
struct BodyReader<R> {
    inner: BufReader<R>,
    mode: BodyMode,
}

impl<R: Read> BodyReader<R> {
    fn read_line(&mut self) -> std::io::Result<Vec<u8>> {
        let mut line = Vec::new();
        self.inner.read_until(b'\n', &mut line)?;
        if !line.ends_with(b"\r\n") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the chunked body ended inside a size line",
            ));
        }
        line.truncate(line.len() - 2);
        Ok(line)
    }
}

impl<R: Read> Read for BodyReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &mut self.mode {
            BodyMode::UntilClose => self.inner.read(buf),
            BodyMode::Length(remaining) => {
                if *remaining == 0 {
                    return Ok(0);
                }
                let limit = buf.len().min(*remaining);
                let read = self.inner.read(&mut buf[..limit])?;
                if read == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "the body ended before its announced length",
                    ));
                }
                *remaining -= read;
                Ok(read)
            }
            BodyMode::Chunked { remaining, done } => {
                if *done {
                    return Ok(0);
                }
                if *remaining == 0 {
                    let line = self.read_line()?;
                    let size = chunk_size(&line).map_err(|error| {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, error)
                    })?;
                    if size == 0 {
                        // Trailer section: header lines until an empty one.
                        loop {
                            if self.read_line()?.is_empty() {
                                break;
                            }
                        }
                        self.mode = BodyMode::Chunked {
                            remaining: 0,
                            done: true,
                        };
                        return Ok(0);
                    }
                    self.mode = BodyMode::Chunked {
                        remaining: size,
                        done: false,
                    };
                }
                let BodyMode::Chunked { remaining, .. } = &mut self.mode else {
                    unreachable!("mode is chunked");
                };
                let limit = buf.len().min(*remaining);
                let read = self.inner.read(&mut buf[..limit])?;
                if read == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "the chunked body ended mid-chunk",
                    ));
                }
                *remaining -= read;
                if *remaining == 0 {
                    let mut crlf = [0u8; 2];
                    self.inner.read_exact(&mut crlf)?;
                    if crlf != *b"\r\n" {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "a chunk was not followed by CRLF",
                        ));
                    }
                }
                Ok(read)
            }
        }
    }
}

/// One JSON value per NDJSON line, as the lines arrive.
pub(crate) struct NdjsonStream {
    lines: BufReader<BodyReader<Box<dyn Read + Send>>>,
    target: String,
    finished: bool,
}

impl Iterator for NdjsonStream {
    type Item = Result<Value, ClientError>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.finished {
            let mut line = Vec::new();
            let read = (&mut self.lines)
                .take(MAX_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut line);
            let read = match read {
                Ok(read) => read,
                Err(source) => {
                    self.finished = true;
                    return Some(Err(stream_error(&self.target, &source)));
                }
            };
            if read == 0 {
                self.finished = true;
                return None;
            }
            if line.len() > MAX_LINE_BYTES {
                self.finished = true;
                return Some(Err(ClientError::Response(format!(
                    "{} sent an NDJSON line longer than {} MiB",
                    self.target,
                    MAX_LINE_BYTES / (1024 * 1024)
                ))));
            }
            let text = line.strip_suffix(b"\n").unwrap_or(&line);
            let text = text.strip_suffix(b"\r").unwrap_or(text);
            if text.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            return Some(serde_json::from_slice(text).map_err(|error| {
                ClientError::Response(format!(
                    "{} sent an NDJSON line that is not JSON ({error}): {}",
                    self.target,
                    super::printable_prefix(text)
                ))
            }));
        }
        None
    }
}

fn stream_error(target: &str, source: &std::io::Error) -> ClientError {
    match source.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => ClientError::Timeout {
            target: target.to_owned(),
            action: "keep receiving the stream from",
        },
        _ => ClientError::StreamInterrupted {
            target: target.to_owned(),
            reason: source.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::PathBuf;

    use serde_json::json;

    use super::*;

    /// Serves one scripted response, written in the given pieces with short
    /// pauses so the client really reads incrementally. Returns the path and
    /// a handle to the request the client sent.
    fn scripted(
        pieces: Vec<&'static [u8]>,
    ) -> (
        tempfile::TempDir,
        PathBuf,
        std::sync::mpsc::Receiver<String>,
    ) {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("scripted.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 4096];
                let read = std::io::Read::read(&mut stream, &mut buffer).unwrap_or(0);
                let _ = sender.send(String::from_utf8_lossy(&buffer[..read]).into_owned());
                for piece in pieces {
                    if stream.write_all(piece).is_err() {
                        return;
                    }
                    let _ = stream.flush();
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        (dir, path, receiver)
    }

    const HEAD: &[u8] =
        b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";

    #[test]
    fn lines_split_across_chunks_are_reassembled_in_order() {
        let (_dir, path, _) = scripted(vec![
            HEAD,
            b"10\r\n{\"type\":\"started\r\n",
            b"7\r\n\",\"n\":1\r\n",
            b"3\r\n}\n{\r\n",
            b"18\r\n\"type\":\"stdout\",\"n\":2}\n\n\r\n",
            b"14\r\n{\"type\":\"exit\",\"n\":3\r\n",
            b"2\r\n}\n\r\n",
            b"0\r\n\r\n",
        ]);
        let client = Client::unix(&path);
        let values: Vec<_> = client
            .stream(Method::Post, "/v2/exec", Some(&json!({"argv": ["true"]})))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            values,
            [
                json!({"type": "started", "n": 1}),
                json!({"type": "stdout", "n": 2}),
                json!({"type": "exit", "n": 3})
            ]
        );
    }

    #[test]
    fn a_stream_cut_before_its_last_chunk_is_interrupted_not_finished() {
        let (_dir, path, _) = scripted(vec![
            HEAD,
            b"13\r\n{\"type\":\"started\"}\n\r\n",
            b"40\r\n{\"type\":\"stdo",
        ]);
        let client = Client::unix(&path);
        let mut stream = client.stream(Method::Post, "/v2/exec", None).unwrap();
        assert_eq!(stream.next().unwrap().unwrap(), json!({"type": "started"}));
        let error = stream.next().unwrap().unwrap_err();
        assert!(
            matches!(error, ClientError::StreamInterrupted { .. }),
            "{error:?}"
        );
        assert!(stream.next().is_none(), "nothing after an interruption");
    }

    #[test]
    fn content_length_and_close_delimited_bodies_stream_too() {
        let (_dir, path, _) = scripted(vec![
            b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Length: 16\r\n\r\n",
            b"{\"a\":1}\n{\"b\":2}\n",
        ]);
        let values: Vec<_> = Client::unix(&path)
            .stream(Method::Get, "/v2/audit/export", None)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(values, [json!({"a": 1}), json!({"b": 2})]);

        let (_dir, path, _) = scripted(vec![
            b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\n\r\n",
            b"{\"a\":1}\n",
            b"{\"b\":2}",
        ]);
        let values: Vec<_> = Client::unix(&path)
            .stream(Method::Get, "/v2/audit/export", None)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(values, [json!({"a": 1}), json!({"b": 2})]);
    }

    #[test]
    fn an_error_status_is_returned_before_any_line() {
        let (_dir, path, _) = scripted(vec![
            b"HTTP/1.1 403 Forbidden\r\nX-Andromeda-API-Version: 2\r\nContent-Length: 62\r\n\r\n",
            b"{\"error\":\"exec_not_authorized\",\"message\":\"no allow decision\"}\n",
        ]);
        let Err(error) = Client::unix(&path).stream(Method::Post, "/v2/exec", None) else {
            panic!("expected an error");
        };
        assert_eq!(error.code(), Some("exec_not_authorized"));
    }

    #[test]
    fn a_missing_version_header_stops_the_stream() {
        let (_dir, path, _) = scripted(vec![b"HTTP/1.1 200 OK\r\n\r\n{\"a\":1}\n"]);
        let Err(error) = Client::unix(&path).stream(Method::Post, "/v2/exec", None) else {
            panic!("expected an error");
        };
        assert!(
            matches!(error, ClientError::VersionMismatch { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn a_non_json_line_is_an_error_with_an_escaped_excerpt() {
        let (_dir, path, _) = scripted(vec![
            b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\n\r\n",
            b"\x1b]0;pwned\x07\n",
        ]);
        let error = Client::unix(&path)
            .stream(Method::Get, "/v2/x", None)
            .unwrap()
            .next()
            .unwrap()
            .unwrap_err();
        let message = error.to_string();
        assert!(
            !message.contains('\x1b') && !message.contains('\x07'),
            "{message:?}"
        );
    }

    #[test]
    fn long_polls_send_a_capped_wait() {
        let (_dir, path, request) = scripted(vec![
            b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Length: 11\r\n\r\n{\"rev\":42}\n",
        ]);
        let value = Client::unix(&path)
            .long_poll(
                "/v2/approvals?state=pending&since_rev=41",
                Duration::from_secs(600),
            )
            .unwrap();
        assert_eq!(value, json!({"rev": 42}));
        let request = request.recv().unwrap();
        assert!(
            request.starts_with(
                "GET /v2/approvals?state=pending&since_rev=41&wait_seconds=25 HTTP/1.1\r\n"
            ),
            "{request}"
        );
    }
}
