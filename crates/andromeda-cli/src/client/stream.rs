//! Long polling and incremental NDJSON reading (T10 §4.2, T10-2).
//!
//! - [`Client::long_poll`] adds `wait_seconds` (capped at 25: the daemon's
//!   per-connection read timeout is 30 s, 00 §4.3) and allows the whole
//!   answer to take `wait + 5` seconds.
//! - [`Client::stream`] reads an `application/x-ndjson` response as it
//!   arrives, decoding `Transfer-Encoding: chunked` incrementally, and yields
//!   one JSON value per line. Every line the peer controls is bounded: the
//!   header block (64 KiB), chunk-size and trailer lines (4 KiB, 64 trailer
//!   lines), NDJSON lines (8 MiB). The header block and an error body must
//!   arrive within 30 s; after that a stream silent for 120 s is broken off.
//!   A stream that ends without its terminating chunk, short of its
//!   `Content-Length`, or inside a line is reported as interrupted, never as
//!   a clean end.
//!
//! A clean end only means the framing was complete. A caller whose protocol
//! has a final event (the `exit` event of `/v2/exec`, T06 §4.12.6) must treat
//! a clean end without it as interrupted too (T10-8).

use std::io::{BufRead as _, BufReader, Read};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::http::{MAX_RESPONSE_BYTES, chunk_size, parse_head, parse_response};
use super::{Client, ClientError, IO_TIMEOUT, Method, Stream};

/// The daemon answers a long poll within this many seconds at most.
pub(crate) const MAX_WAIT_SECONDS: u64 = 25;
/// Extra time on top of the requested wait.
const WAIT_SLACK: Duration = Duration::from_secs(5);
/// A stream with no data for this long is broken off.
pub(crate) const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Longest accepted NDJSON line, without its line ending.
pub(crate) const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;
/// Longest accepted response header block.
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// Longest accepted chunk-size or trailer line, without its CRLF.
const MAX_CONTROL_LINE_BYTES: usize = 4096;
/// Most trailer lines after the last chunk.
const MAX_TRAILER_LINES: usize = 64;

impl Client {
    /// `GET path` with `wait_seconds = min(⌈wait⌉, 25)`; the whole answer must
    /// arrive within that plus 5 seconds.
    ///
    /// # Errors
    /// As [`Client::send`], and a [`ClientError::Request`] when `path`
    /// already carries `wait_seconds`. A daemon restart during the wait shows
    /// up as [`ClientError::EmptyResponse`] (the connection closes without an
    /// answer) or as unreachable on the next attempt; a polling loop checks
    /// [`ClientError::may_be_restart`] and polls again (T10 §4.10).
    pub(crate) fn long_poll(&self, path: &str, wait: Duration) -> Result<Value, ClientError> {
        self.long_poll_within(path, wait, WAIT_SLACK)
    }

    fn long_poll_within(
        &self,
        path: &str,
        wait: Duration,
        slack: Duration,
    ) -> Result<Value, ClientError> {
        let query = path.split_once('?').map_or("", |(_, query)| query);
        if query
            .split('&')
            .any(|pair| pair.split('=').next() == Some("wait_seconds"))
        {
            return Err(ClientError::Request(
                "the long-poll path already sets wait_seconds".to_owned(),
            ));
        }
        // Round up: a wait under a second must not become 0, which would
        // make a polling loop spin.
        let seconds = (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).min(MAX_WAIT_SECONDS);
        let seconds_text = seconds.to_string();
        let target = super::http::with_query(path, &[("wait_seconds", Some(&seconds_text))]);
        let response = self.exchange(
            Method::Get,
            &target,
            None,
            Duration::from_secs(seconds) + slack,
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
        self.stream_with(method, path, body, STREAM_IDLE_TIMEOUT, IO_TIMEOUT)
    }

    /// [`Client::stream`], but the body is handed out as the bytes sent:
    /// lines exactly as they arrived (the audit export, whose lines are
    /// hashed, T10-14), or copied whole.
    ///
    /// # Errors
    /// As [`Client::stream`].
    pub(crate) fn stream_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<RawStream, ClientError> {
        self.raw_with(method, path, body, STREAM_IDLE_TIMEOUT, IO_TIMEOUT)
    }

    /// [`Client::stream`] with its timeouts: `idle` between reads of the
    /// body, `head` for the header block (and an error body) in all.
    fn stream_with(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        idle: Duration,
        head: Duration,
    ) -> Result<NdjsonStream, ClientError> {
        Ok(NdjsonStream {
            raw: self.raw_with(method, path, body, idle, head)?,
        })
    }

    fn raw_with(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        idle: Duration,
        head: Duration,
    ) -> Result<RawStream, ClientError> {
        let connection = self.open_request(method, path, body, Some(idle.min(IO_TIMEOUT)))?;
        let mut reader = BufReader::new(Timed {
            stream: connection,
            idle,
            deadline: Some(Instant::now() + head),
        });
        let read_error = |source| self.io_error("read the response from", source);
        let mut head_bytes = Vec::new();
        loop {
            // `head_bytes` is at most MAX_HEAD_BYTES here, so the budget is
            // at least one byte; a line without `\n` stops at the budget.
            let budget = (MAX_HEAD_BYTES + 1 - head_bytes.len()) as u64;
            let read = (&mut reader)
                .take(budget)
                .read_until(b'\n', &mut head_bytes)
                .map_err(read_error)?;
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
        if head_bytes.is_empty() {
            return Err(ClientError::EmptyResponse {
                target: self.target(),
            });
        }
        let (head, _) = parse_head(&head_bytes).map_err(ClientError::Response)?;
        self.check_version(path, header(&head.headers, "x-andromeda-api-version"))?;
        if !(200..300).contains(&head.status) {
            // Still under the 30 s deadline; over 64 MiB is an error, not a
            // silent cut (T10 §4.2).
            let mut rest = Vec::new();
            (&mut reader)
                .take(MAX_RESPONSE_BYTES + 1)
                .read_to_end(&mut rest)
                .map_err(read_error)?;
            if rest.len() as u64 > MAX_RESPONSE_BYTES {
                return Err(ClientError::Response(format!(
                    "the response from {} exceeds {} MiB",
                    self.target(),
                    MAX_RESPONSE_BYTES / (1024 * 1024)
                )));
            }
            let mut whole = head_bytes;
            whole.extend_from_slice(&rest);
            let response = parse_response(&whole).map_err(ClientError::Response)?;
            return Err(self
                .interpret(method, path, &response)
                .expect_err("a non-2xx status is an error"));
        }
        // From here on only the idle timeout applies.
        reader.get_mut().deadline = None;
        let mode = if head.chunked {
            BodyMode::Chunked
        } else if let Some(length) = head.content_length {
            BodyMode::Length(length)
        } else {
            BodyMode::UntilClose
        };
        Ok(RawStream {
            lines: BufReader::new(BodyReader {
                inner: reader,
                mode,
                chunk: ChunkState::default(),
            }),
            target: self.target(),
            idle,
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

/// The connection, with a per-read idle timeout and, while set, an overall
/// deadline.
struct Timed {
    stream: Stream,
    idle: Duration,
    deadline: Option<Instant>,
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let timeout = match self.deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "the response did not arrive in time",
                    ));
                }
                remaining.min(self.idle)
            }
            None => self.idle,
        };
        // macOS answers EINVAL once the peer has closed; the previous
        // timeout then stays in force.
        let _ = self.stream.set_read_timeout(Some(timeout));
        loop {
            match self.stream.read(buf) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                outcome => return outcome,
            }
        }
    }
}

enum BodyMode {
    Chunked,
    Length(usize),
    UntilClose,
}

#[derive(Default)]
struct ChunkState {
    /// Data bytes left in the current chunk.
    remaining: usize,
    /// The CRLF after the last chunk's data is still to be read. It is read
    /// on the next call, so data already received is handed out even when
    /// the peer stops right after it.
    crlf_due: bool,
    done: bool,
}

/// Decodes the response body incrementally.
struct BodyReader<R> {
    inner: BufReader<R>,
    mode: BodyMode,
    chunk: ChunkState,
}

fn invalid(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.to_owned())
}

fn cut_short(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, message.to_owned())
}

impl<R: Read> BodyReader<R> {
    /// One CRLF-terminated chunk-size or trailer line, at most 4 KiB.
    fn read_control_line(&mut self, what: &str) -> std::io::Result<Vec<u8>> {
        let mut line = Vec::new();
        (&mut self.inner)
            .take(MAX_CONTROL_LINE_BYTES as u64 + 2)
            .read_until(b'\n', &mut line)?;
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return Ok(line);
        }
        if line.ends_with(b"\n") {
            return Err(invalid(&format!("a chunk {what} line ended without CRLF")));
        }
        if line.len() >= MAX_CONTROL_LINE_BYTES + 2 {
            return Err(invalid(&format!(
                "a chunk {what} line is longer than 4 KiB"
            )));
        }
        Err(cut_short(&format!(
            "the chunked body ended inside a {what} line"
        )))
    }

    fn read_chunked(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.chunk.done {
            return Ok(0);
        }
        if self.chunk.remaining == 0 {
            if self.chunk.crlf_due {
                let mut crlf = [0u8; 2];
                self.inner.read_exact(&mut crlf).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::UnexpectedEof {
                        cut_short("the chunked body ended before a chunk's CRLF")
                    } else {
                        error
                    }
                })?;
                if crlf != *b"\r\n" {
                    return Err(invalid("a chunk was not followed by CRLF"));
                }
                self.chunk.crlf_due = false;
            }
            let line = self.read_control_line("size")?;
            let size = chunk_size(&line).map_err(|error| invalid(&error))?;
            if size == 0 {
                // Trailer section: header lines until an empty one.
                for _ in 0..=MAX_TRAILER_LINES {
                    if self.read_control_line("trailer")?.is_empty() {
                        self.chunk.done = true;
                        return Ok(0);
                    }
                }
                return Err(invalid("the chunked body has more than 64 trailer lines"));
            }
            self.chunk.remaining = size;
        }
        let limit = buf.len().min(self.chunk.remaining);
        let read = self.inner.read(&mut buf[..limit])?;
        if read == 0 {
            return Err(cut_short("the chunked body ended mid-chunk"));
        }
        self.chunk.remaining -= read;
        self.chunk.crlf_due = self.chunk.remaining == 0;
        Ok(read)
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
                    return Err(cut_short("the body ended before its announced length"));
                }
                *remaining -= read;
                Ok(read)
            }
            BodyMode::Chunked => self.read_chunked(buf),
        }
    }
}

/// A streamed response body as the bytes sent. The first error ends it:
/// after a broken line nothing later can be trusted to be in step.
pub(crate) struct RawStream {
    lines: BufReader<BodyReader<Timed>>,
    target: String,
    idle: Duration,
    finished: bool,
}

impl RawStream {
    /// Ends the stream with `error`.
    fn fail<T>(&mut self, error: ClientError) -> Result<T, ClientError> {
        self.finished = true;
        Err(error)
    }

    fn interrupted<T>(&mut self, reason: String) -> Result<T, ClientError> {
        let target = self.target.clone();
        self.fail(ClientError::StreamInterrupted { target, reason })
    }

    fn read_failed(&self, source: &std::io::Error) -> String {
        if matches!(
            source.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            // The daemon kills the child of a client that went silent this
            // long (`client_disconnected`): the outcome is unknown, not
            // merely late.
            format!("no data for {} s", self.idle.as_secs())
        } else {
            source.to_string()
        }
    }

    /// The next line without its `\n`, byte for byte (a `\r` before it is
    /// kept), at most 8 MiB; `None` at a clean end. A body that ends
    /// inside a line is interrupted.
    pub(crate) fn next_line(&mut self) -> Option<Result<Vec<u8>, ClientError>> {
        if self.finished {
            return None;
        }
        let mut line = Vec::new();
        // Room for the longest line plus CRLF.
        let read = (&mut self.lines)
            .take(MAX_LINE_BYTES as u64 + 2)
            .read_until(b'\n', &mut line);
        match read {
            Ok(0) => {
                self.finished = true;
                return None;
            }
            Ok(_) => {}
            Err(source) => {
                let reason = self.read_failed(&source);
                return Some(self.interrupted(reason));
            }
        }
        let terminated = line.ends_with(b"\n");
        if terminated {
            line.pop();
        }
        let content = line.strip_suffix(b"\r").unwrap_or(&line);
        if content.len() > MAX_LINE_BYTES {
            let error = ClientError::Response(format!(
                "{} sent an NDJSON line longer than {} MiB",
                self.target,
                MAX_LINE_BYTES / (1024 * 1024)
            ));
            return Some(self.fail(error));
        }
        if !terminated {
            let reason = format!(
                "the stream ended inside a line: {}",
                super::printable_prefix(content)
            );
            return Some(self.interrupted(reason));
        }
        Some(Ok(line))
    }

    /// Copies the rest of the body to `out` as it arrives; the number of
    /// bytes.
    pub(crate) fn copy_to(&mut self, out: &mut dyn std::io::Write) -> Result<u64, CopyError> {
        let mut total = 0u64;
        let mut buffer = vec![0u8; 64 * 1024];
        while !self.finished {
            let read = match self.lines.read(&mut buffer) {
                Ok(0) => {
                    self.finished = true;
                    break;
                }
                Ok(read) => read,
                Err(source) if source.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(source) => {
                    let reason = self.read_failed(&source);
                    self.finished = true;
                    return Err(CopyError::Stream(ClientError::StreamInterrupted {
                        target: self.target.clone(),
                        reason,
                    }));
                }
            };
            out.write_all(&buffer[..read]).map_err(CopyError::Write)?;
            total += read as u64;
        }
        Ok(total)
    }
}

/// Why [`RawStream::copy_to`] stopped.
#[derive(Debug)]
pub(crate) enum CopyError {
    /// Writing to `out` failed.
    Write(std::io::Error),
    /// The stream broke off.
    Stream(ClientError),
}

/// One JSON value per NDJSON line, as the lines arrive. The first error
/// ends the iteration.
pub(crate) struct NdjsonStream {
    raw: RawStream,
}

impl NdjsonStream {
    /// The next line, parsed and as it arrived (without its line ending),
    /// for a caller that passes the stream on byte for byte (`exec --json`,
    /// T10 §4.6.7). The same checks and errors as the iterator.
    pub(crate) fn next_line(&mut self) -> Option<Result<(Value, Vec<u8>), ClientError>> {
        loop {
            let mut line = match self.raw.next_line()? {
                Ok(line) => line,
                Err(error) => return Some(Err(error)),
            };
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            return Some(match serde_json::from_slice(&line) {
                Ok(value) => Ok((value, line)),
                Err(error) => {
                    let error = ClientError::Response(format!(
                        "{} sent an NDJSON line that is not JSON ({error}): {}",
                        self.raw.target,
                        super::printable_prefix(&line)
                    ));
                    self.raw.fail(error)
                }
            });
        }
    }
}

impl Iterator for NdjsonStream {
    type Item = Result<Value, ClientError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_line().map(|line| line.map(|(value, _)| value))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::PathBuf;

    use serde_json::json;

    use super::*;

    /// Serves one scripted response, written in the given pieces with short
    /// pauses so the client really reads incrementally, then keeps the
    /// connection open for `linger` before closing it. Returns the path and
    /// a handle to the request the client sent.
    fn scripted_lingering(
        pieces: Vec<Vec<u8>>,
        linger: Duration,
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
                    if stream.write_all(&piece).is_err() {
                        return;
                    }
                    let _ = stream.flush();
                    std::thread::sleep(Duration::from_millis(5));
                }
                std::thread::sleep(linger);
            }
        });
        (dir, path, receiver)
    }

    fn scripted(
        pieces: Vec<&'static [u8]>,
    ) -> (
        tempfile::TempDir,
        PathBuf,
        std::sync::mpsc::Receiver<String>,
    ) {
        scripted_lingering(
            pieces.into_iter().map(<[u8]>::to_vec).collect(),
            Duration::ZERO,
        )
    }

    const HEAD: &[u8] =
        b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
    const PLAIN_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\n\r\n";

    fn collect(path: &std::path::Path) -> Vec<Result<Value, ClientError>> {
        Client::unix(path)
            .stream(Method::Post, "/v2/exec", None)
            .unwrap()
            .collect()
    }

    fn assert_interrupted(outcome: &[Result<Value, ClientError>], values: usize) {
        assert_eq!(outcome.len(), values + 1, "{outcome:?}");
        assert!(outcome[..values].iter().all(Result::is_ok), "{outcome:?}");
        assert!(
            matches!(outcome[values], Err(ClientError::StreamInterrupted { .. })),
            "{outcome:?}"
        );
    }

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
            b"0\r\nX-Trailer: 1\r\n\r\n",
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

    /// Cut exactly at a chunk boundary, or after a chunk's data but before
    /// its CRLF: interrupted, and the data already received is handed out.
    #[test]
    fn a_stream_cut_at_a_chunk_boundary_is_interrupted_after_its_data() {
        let (_dir, path, _) = scripted(vec![HEAD, b"10\r\n{\"type\":\"exit\"}\n\r\n"]);
        assert_interrupted(&collect(&path), 1);
        let (_dir, path, _) = scripted(vec![HEAD, b"10\r\n{\"type\":\"exit\"}\n"]);
        let outcome = collect(&path);
        assert_interrupted(&outcome, 1);
        assert_eq!(*outcome[0].as_ref().unwrap(), json!({"type": "exit"}));
    }

    /// Adversarial: a peer that sends a header, chunk-size or trailer line
    /// without end cannot make the client buffer it without bound.
    #[test]
    fn endless_header_and_chunk_lines_are_refused() {
        let endless = || vec![b'7'; 1024 * 1024];
        let (_dir, path, _) = scripted_lingering(
            vec![b"HTTP/1.1 200 OK\r\nX-Long: ".to_vec(), endless()],
            Duration::from_secs(5),
        );
        let started = Instant::now();
        let Err(error) = Client::unix(&path).stream(Method::Post, "/v2/exec", None) else {
            panic!("expected an error");
        };
        assert!(error.to_string().contains("larger than 64 KiB"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(4));

        let mut many_headers = b"HTTP/1.1 200 OK\r\n".to_vec();
        many_headers.extend(b"X-A: b\r\n".repeat(10_000));
        let (_dir, path, _) = scripted_lingering(vec![many_headers], Duration::from_secs(5));
        let Err(error) = Client::unix(&path).stream(Method::Post, "/v2/exec", None) else {
            panic!("expected an error");
        };
        assert!(error.to_string().contains("larger than 64 KiB"), "{error}");

        for tail in [
            endless(),
            [b"0\r\nX-Trailer: ".as_slice(), &endless()].concat(),
            [b"0\r\n".as_slice(), &b"X-T: 1\r\n".repeat(100)].concat(),
        ] {
            let (_dir, path, _) =
                scripted_lingering(vec![HEAD.to_vec(), tail], Duration::from_secs(5));
            let started = Instant::now();
            let outcome = collect(&path);
            assert_eq!(outcome.len(), 1, "{outcome:?}");
            let error = outcome[0].as_ref().unwrap_err().to_string();
            assert!(
                error.contains("longer than 4 KiB") || error.contains("64 trailer lines"),
                "{error}"
            );
            assert!(started.elapsed() < Duration::from_secs(4));
        }
    }

    /// Adversarial: a peer that trickles the header block one byte at a
    /// time, each within the idle timeout, still hits the head deadline.
    #[test]
    fn a_trickled_header_block_hits_the_deadline() {
        let trickle: Vec<Vec<u8>> =
            b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nX-Slow: 1\r\n"
                .iter()
                .map(|byte| vec![*byte])
                .collect();
        let (_dir, path, _) = scripted_lingering(trickle, Duration::from_secs(5));
        let started = Instant::now();
        let Err(error) = Client::unix(&path).stream_with(
            Method::Post,
            "/v2/exec",
            None,
            Duration::from_secs(2),
            Duration::from_millis(150),
        ) else {
            panic!("expected an error");
        };
        assert!(matches!(error, ClientError::Timeout { .. }), "{error:?}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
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

        let (_dir, path, _) = scripted(vec![PLAIN_HEAD, b"{\"a\":1}\n", b"{\"b\":2}\n"]);
        let values: Vec<_> = Client::unix(&path)
            .stream(Method::Get, "/v2/audit/export", None)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(values, [json!({"a": 1}), json!({"b": 2})]);
    }

    /// A body that stops inside a line or short of its length is cut off,
    /// not finished (T10 §4.10: `exec` then exits 125).
    #[test]
    fn a_truncated_body_is_interrupted() {
        let (_dir, path, _) = scripted(vec![PLAIN_HEAD, b"{\"a\":1}\n", b"{\"event\":\"stdo"]);
        assert_interrupted(&collect(&path), 1);
        let (_dir, path, _) = scripted(vec![
            b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Length: 40\r\n\r\n",
            b"{\"a\":1}\n",
        ]);
        assert_interrupted(&collect(&path), 1);
    }

    #[test]
    fn a_silent_stream_is_interrupted_after_the_idle_timeout() {
        let (_dir, path, _) = scripted_lingering(
            vec![HEAD.to_vec(), b"8\r\n{\"a\":1}\n\r\n".to_vec()],
            Duration::from_secs(5),
        );
        let started = Instant::now();
        let outcome: Vec<_> = Client::unix(&path)
            .stream_with(
                Method::Post,
                "/v2/exec",
                None,
                Duration::from_millis(300),
                IO_TIMEOUT,
            )
            .unwrap()
            .collect();
        assert_interrupted(&outcome, 1);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(
            outcome[1]
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("outcome of the operation is unknown")
        );
    }

    #[test]
    fn lines_over_8_mib_end_the_stream() {
        let mut long = b"{\"a\":\"".to_vec();
        long.extend(vec![b'x'; MAX_LINE_BYTES]);
        long.extend(b"\"}\n{\"after\":1}\n");
        let (_dir, path, _) = scripted_lingering(vec![PLAIN_HEAD.to_vec(), long], Duration::ZERO);
        let outcome = collect(&path);
        assert_eq!(outcome.len(), 1, "nothing after the long line");
        assert!(
            outcome[0]
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("longer than 8 MiB")
        );

        // Exactly 8 MiB plus CRLF is accepted.
        let mut exact = b"\"".to_vec();
        exact.extend(vec![b'y'; MAX_LINE_BYTES - 2]);
        exact.extend(b"\"\r\n");
        let (_dir, path, _) = scripted_lingering(vec![PLAIN_HEAD.to_vec(), exact], Duration::ZERO);
        let outcome = collect(&path);
        assert_eq!(outcome.len(), 1);
        assert_eq!(
            outcome[0].as_ref().unwrap().as_str().unwrap().len(),
            MAX_LINE_BYTES - 2
        );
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
    fn a_closed_connection_without_an_answer_is_its_own_error() {
        let (_dir, path, _) = scripted(vec![]);
        let Err(error) = Client::unix(&path).stream(Method::Post, "/v2/exec", None) else {
            panic!("expected an error");
        };
        assert!(
            matches!(error, ClientError::EmptyResponse { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn non_json_lines_are_errors_with_an_escaped_excerpt_and_end_the_stream() {
        for bad in [b"\x1b]0;pwned\x07\n".as_slice(), b"\"\xff\xfe\"\n"] {
            let (_dir, path, _) = scripted_lingering(
                vec![
                    PLAIN_HEAD.to_vec(),
                    bad.to_vec(),
                    b"{\"after\":1}\n".to_vec(),
                ],
                Duration::ZERO,
            );
            let outcome: Vec<_> = Client::unix(&path)
                .stream(Method::Get, "/v2/x", None)
                .unwrap()
                .collect();
            assert_eq!(outcome.len(), 1, "{outcome:?}");
            let message = outcome[0].as_ref().unwrap_err().to_string();
            assert!(message.contains("not JSON"), "{message}");
            assert!(
                !message.contains('\x1b') && !message.contains('\x07'),
                "{message:?}"
            );
        }
    }

    /// The body of an error status is still bounded by the 30 s deadline
    /// and by 64 MiB; neither is a silent cut.
    #[test]
    fn error_bodies_are_bounded() {
        let mut huge = b"HTTP/1.1 500 Oops\r\nX-Andromeda-API-Version: 2\r\n\r\n".to_vec();
        huge.extend(vec![
            b' ';
            usize::try_from(MAX_RESPONSE_BYTES).unwrap() + 10
        ]);
        let (_dir, path, _) = scripted_lingering(vec![huge], Duration::ZERO);
        let Err(error) = Client::unix(&path).stream(Method::Post, "/v2/exec", None) else {
            panic!("expected an error");
        };
        assert!(error.to_string().contains("exceeds 64 MiB"), "{error}");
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

    #[test]
    fn short_waits_round_up_and_the_deadline_holds() {
        let answer: &[u8] =
            b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Length: 3\r\n\r\n{}\n";
        for (wait, sent) in [
            (Duration::from_secs(3), "wait_seconds=3 "),
            (Duration::from_millis(200), "wait_seconds=1 "),
            (Duration::ZERO, "wait_seconds=0 "),
        ] {
            let (_dir, path, request) = scripted(vec![answer]);
            Client::unix(&path)
                .long_poll("/v2/approvals", wait)
                .unwrap();
            let request = request.recv().unwrap();
            assert!(request.contains(sent), "{request}");
        }

        // A daemon that never answers is cut off at wait + slack.
        let (_dir, path, _) = scripted_lingering(Vec::new(), Duration::from_secs(5));
        let started = Instant::now();
        let error = Client::unix(&path)
            .long_poll_within("/v2/approvals", Duration::ZERO, Duration::from_millis(300))
            .unwrap_err();
        assert!(matches!(error, ClientError::Timeout { .. }), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(3));

        let error = Client::unix(&path)
            .long_poll("/v2/approvals?wait_seconds=3", Duration::ZERO)
            .unwrap_err();
        assert!(matches!(error, ClientError::Request(_)), "{error:?}");
    }

    /// T10 §4.10: a daemon that restarts during the wait closes the
    /// connection after reading the request; the loop sees a restart, not a
    /// fatal error.
    #[test]
    fn a_restart_during_a_long_poll_looks_like_a_restart() {
        let (_dir, path, _) = scripted(vec![]);
        let error = Client::unix(&path)
            .long_poll("/v2/approvals", Duration::from_secs(1))
            .unwrap_err();
        assert!(
            matches!(error, ClientError::EmptyResponse { .. }),
            "{error:?}"
        );
        assert!(error.may_be_restart());
        let missing = Client::unix(path.with_file_name("gone.sock"))
            .long_poll("/v2/approvals", Duration::from_secs(1))
            .unwrap_err();
        assert!(missing.may_be_restart());
        assert!(!ClientError::Response("x".into()).may_be_restart());
    }
}
