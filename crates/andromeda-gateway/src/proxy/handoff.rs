//! The shared `127.0.0.1:7780` listener (T05 §4.6.1, T06 §4.9.3): the
//! request line decides whether a connection is the model gateway's
//! (origin-form) or the egress proxy's (`CONNECT`, absolute URI).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;

/// Longest request line the listener reads before deciding.
pub const MAX_REQUEST_LINE: usize = 8 * 1024;

/// The egress proxy as the gateway's listener sees it. `andromedad`
/// implements it with T06's `egress::route` and `EgressProxy::handle`, so
/// this crate does not depend on the executor.
pub trait Handoff: Send + Sync + 'static {
    /// Whether the request with this request line (without CRLF) is the
    /// egress proxy's.
    fn claims(&self, request_line: &[u8]) -> bool;

    /// Serves the connection; `already_read` are the bytes the listener
    /// read, request line included.
    ///
    /// `slot` is the connection's place under the listener's
    /// `max_connections`. The proxy must hold it until the connection is
    /// counted by the proxy's own limits (its head read, credentials
    /// checked and tunnel lease taken), then release it, so a long tunnel
    /// does not occupy the gateway's places. A connection that never gets
    /// that far (a bare `CONNECT` line, a stalled head) must keep it until
    /// it ends: otherwise any local process could open unbounded
    /// connections past both limits (#180 review).
    fn handle(
        &self,
        stream: TcpStream,
        already_read: Vec<u8>,
        slot: ConnectionSlot,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// A connection's place under the listener's `max_connections`, freed when
/// dropped or [`released`](ConnectionSlot::release).
#[derive(Debug)]
pub struct ConnectionSlot {
    /// Held only to be dropped.
    _permit: OwnedSemaphorePermit,
}

impl ConnectionSlot {
    pub(crate) fn new(permit: OwnedSemaphorePermit) -> Self {
        Self { _permit: permit }
    }

    /// Frees the place now (the proxy counts the connection itself).
    pub fn release(self) {}
}

/// What the first line of a connection says. `Debug` shows lengths only:
/// a request line can carry a token in its query.
#[derive(PartialEq, Eq)]
pub enum FirstLine {
    /// Bytes read so far, ending after the request line's LF.
    Line(Vec<u8>),
    /// The client closed before sending a whole line.
    Closed,
    /// More than [`MAX_REQUEST_LINE`] bytes without LF.
    TooLong,
}

impl std::fmt::Debug for FirstLine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Line(line) => write!(formatter, "Line({} bytes)", line.len()),
            Self::Closed => formatter.write_str("Closed"),
            Self::TooLong => formatter.write_str("TooLong"),
        }
    }
}

/// Reads up to the end of the first line. May read past it (whatever one
/// `read` returned); every byte read is returned, to be replayed.
///
/// # Errors
/// The I/O error of the stream.
pub async fn read_first_line<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(FirstLine, Vec<u8>)> {
    let mut read = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        if let Some(end) = read.iter().position(|byte| *byte == b'\n') {
            // The line itself, however it arrived, must fit.
            if end > MAX_REQUEST_LINE {
                return Ok((FirstLine::TooLong, read));
            }
            let line = read[..=end].to_vec();
            return Ok((FirstLine::Line(line), read));
        }
        if read.len() > MAX_REQUEST_LINE {
            return Ok((FirstLine::TooLong, read));
        }
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Ok((FirstLine::Closed, read));
        }
        read.extend_from_slice(&chunk[..count]);
    }
}

/// The request line without its line ending.
#[must_use]
pub fn trim_line(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Whether a request line is origin-form (`METHOD /path HTTP/1.1`).
#[must_use]
pub fn origin_form(line: &[u8]) -> bool {
    let mut parts = line.split(|byte| *byte == b' ');
    let _method = parts.next();
    parts
        .next()
        .is_some_and(|target| target.first() == Some(&b'/'))
}

/// A stream that first replays bytes already read from it.
pub struct Rewind<S> {
    prefix: Vec<u8>,
    position: usize,
    inner: S,
}

impl<S> Rewind<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            position: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.position < self.prefix.len() {
            let available = &self.prefix[self.position..];
            let count = available.len().min(buf.remaining());
            buf.put_slice(&available[..count]);
            self.position += count;
            if self.position == self.prefix.len() {
                self.prefix = Vec::new();
                self.position = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(context, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_first_line_is_read_and_replayed_whole() {
        let mut input: &[u8] = b"GET /openai/models HTTP/1.1\r\nHost: x\r\n\r\n";
        let (line, read) = read_first_line(&mut input).await.unwrap();
        assert_eq!(
            line,
            FirstLine::Line(b"GET /openai/models HTTP/1.1\r\n".to_vec())
        );
        let mut replay = Rewind::new(read, input);
        let mut all = Vec::new();
        replay.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"GET /openai/models HTTP/1.1\r\nHost: x\r\n\r\n");
    }

    #[tokio::test]
    async fn an_endless_line_and_a_short_close_are_told_apart() {
        let long = vec![b'a'; MAX_REQUEST_LINE + 100];
        let (line, _) = read_first_line(&mut long.as_slice()).await.unwrap();
        assert_eq!(line, FirstLine::TooLong);
        // Adversarial: the line feed arriving in the same read does not let
        // a long line through.
        let mut ended = vec![b'a'; MAX_REQUEST_LINE + 10];
        ended.extend_from_slice(b"\r\n");
        let mut reader = tokio::io::BufReader::with_capacity(64 * 1024, ended.as_slice());
        let (line, _) = read_first_line(&mut reader).await.unwrap();
        assert_eq!(line, FirstLine::TooLong);
        let (line, read) = read_first_line(&mut &b"GET /x"[..]).await.unwrap();
        assert_eq!((line, read), (FirstLine::Closed, b"GET /x".to_vec()));
    }

    #[test]
    fn origin_form_is_a_path() {
        assert!(origin_form(b"POST /anthropic/v1/messages HTTP/1.1"));
        assert!(!origin_form(b"CONNECT example.com:443 HTTP/1.1"));
        assert!(!origin_form(b"GET http://example.com/ HTTP/1.1"));
        assert!(!origin_form(b"GET"));
        assert_eq!(trim_line(b"GET / HTTP/1.1\r\n"), b"GET / HTTP/1.1");
    }
}
