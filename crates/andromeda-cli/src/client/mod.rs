//! The control-interface client (T10 §4.2).
//!
//! HTTP/1.1 over the daemon's UNIX socket, blocking, one connection per
//! request. No credentials are sent on the socket: `andromedad` identifies
//! the caller from the peer's credentials, and a fresh connection per request
//! makes every request's identity the caller's identity *now*. The v0.1 TCP
//! compatibility listener (and Android's token mode) still uses a bearer
//! token, through [`Transport::Tcp`].

pub(crate) mod http;
pub(crate) mod stream;

use std::fmt;
use std::io::{Read as _, Write as _};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use andromeda_core::paths::{InstallLayout, Paths, install_layout};
use serde_json::Value;

use self::http::{HttpResponse, MAX_RESPONSE_BYTES, parse_response, request_head, validate_path};

/// `connect(2)` on a UNIX socket has no timeout in `std`; the connect runs on
/// a helper thread and the caller waits this long (T10 §4.2).
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Read and write timeout of an ordinary request.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// The API version every `/v2` response must declare.
pub(crate) const API_VERSION: &str = "2";
const API_VERSION_HEADER: &str = "x-andromeda-api-version";

/// A JSON request body as bytes.
fn encode(body: Option<&Value>) -> Result<Option<Vec<u8>>, ClientError> {
    body.map(serde_json::to_vec).transpose().map_err(|error| {
        ClientError::Request(format!("could not encode the request body: {error}"))
    })
}

/// The control socket: `--socket`, else `ANDROMEDA_SOCKET` (both handled by
/// clap), else the platform layout's default. There is never a fallback to
/// TCP, nor to a relative path (which could name a socket an agent planted in
/// the working directory).
///
/// # Panics
/// Never in practice: the Linux and FreeBSD layouts need no configuration
/// (`the_default_socket_is_the_layout_default`).
pub(crate) fn default_socket() -> PathBuf {
    let layout = install_layout().unwrap_or(InstallLayout::LinuxFhs);
    Paths::for_layout(&layout)
        .expect("the Linux and FreeBSD layouts need no configuration")
        .control_socket()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    Get,
    Post,
    Put,
    Delete,
}

impl Method {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

/// How requests reach the daemon.
pub(crate) enum Transport {
    /// The default. No credentials: the kernel identifies the peer (T04 §4.4).
    Unix { path: PathBuf },
    /// v0.1 TCP compatibility listener, enabled only by deployment config.
    Tcp {
        host: String,
        port: u16,
        /// `host:port` as it goes into the `Host` header.
        authority: String,
        token: String,
    },
}

// The token must never reach a log line, an error message or a panic message.
impl fmt::Debug for Transport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unix { path } => formatter.debug_struct("Unix").field("path", path).finish(),
            Self::Tcp { authority, .. } => formatter
                .debug_struct("Tcp")
                .field("authority", authority)
                .field("token", &"<redacted>")
                .finish(),
        }
    }
}

/// A blocking control-interface client.
#[derive(Debug)]
pub(crate) struct Client {
    transport: Transport,
}

/// An open connection.
pub(crate) enum Stream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Stream {
    pub(crate) fn set_read_timeout(&self, read: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Unix(stream) => stream.set_read_timeout(read),
            Self::Tcp(stream) => stream.set_read_timeout(read),
        }
    }

    fn set_timeouts(&self, read: Option<Duration>, write: Duration) -> std::io::Result<()> {
        match self {
            Self::Unix(stream) => {
                stream.set_read_timeout(read)?;
                stream.set_write_timeout(Some(write))
            }
            Self::Tcp(stream) => {
                stream.set_read_timeout(read)?;
                stream.set_write_timeout(Some(write))
            }
        }
    }
}

impl std::io::Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.read(buf),
            Self::Tcp(stream) => stream.read(buf),
        }
    }
}

impl std::io::Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.write(buf),
            Self::Tcp(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Unix(stream) => stream.flush(),
            Self::Tcp(stream) => stream.flush(),
        }
    }
}

impl Client {
    pub(crate) fn unix(path: impl Into<PathBuf>) -> Self {
        Self {
            transport: Transport::Unix { path: path.into() },
        }
    }

    /// The v0.1 TCP transport. The bearer token may only travel to a
    /// loopback host and may not contain bytes that could add a header.
    ///
    /// # Errors
    /// Returns [`ClientError::Request`] for a host that is not `localhost`
    /// or a loopback IP, or a token with bytes outside visible ASCII.
    pub(crate) fn tcp(
        host: String,
        port: u16,
        authority: String,
        token: String,
    ) -> Result<Self, ClientError> {
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.to_canonical().is_loopback());
        if !loopback {
            return Err(ClientError::Request(format!(
                "refusing to send the bearer token to {host}: it is not a loopback address"
            )));
        }
        if token.is_empty() || !token.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
            return Err(ClientError::Request(
                "the token file holds bytes that cannot go into an HTTP header".to_owned(),
            ));
        }
        Ok(Self {
            transport: Transport::Tcp {
                host,
                port,
                authority,
                token,
            },
        })
    }

    /// What the client talks to, for banners and messages: the socket path or
    /// the `http://` origin.
    pub(crate) fn target(&self) -> String {
        match &self.transport {
            Transport::Unix { path } => path.display().to_string(),
            Transport::Tcp { authority, .. } => format!("http://{authority}"),
        }
    }

    /// Sends one request and returns the JSON body of a 2xx response.
    ///
    /// # Errors
    /// Returns [`ClientError`] when the socket is missing or refuses, the
    /// exchange fails or times out, the response is not HTTP or not JSON, a
    /// `/v2` response lacks `X-Andromeda-API-Version: 2`, or the status is
    /// not 2xx (with the daemon's error code and message).
    pub(crate) fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ClientError> {
        let response = self.exchange(method, path, body, IO_TIMEOUT)?;
        self.interpret(method, path, &response)
    }

    /// [`Client::send`] for a request andromedad may take long to answer
    /// (a change's apply, T09 §4.5.2): the whole exchange may last
    /// `deadline`, and the answer may be silent that long. [`Client::send`]
    /// gives up on 30 s of silence.
    ///
    /// # Errors
    /// As [`Client::send`].
    pub(crate) fn send_within(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        deadline: Duration,
    ) -> Result<Value, ClientError> {
        let body = encode(body)?;
        let response = self.exchange_bytes(method, path, body.as_deref(), deadline, deadline)?;
        self.interpret(method, path, &response)
    }

    /// [`Client::send`] with a body already encoded as JSON bytes: the
    /// bytes go to the socket as they are, without a copy the caller cannot
    /// wipe (`keys add` sends a key this way, T10-5).
    ///
    /// # Errors
    /// As [`Client::send`].
    pub(crate) fn send_bytes(
        &self,
        method: Method,
        path: &str,
        body: &[u8],
    ) -> Result<Value, ClientError> {
        let response = self.exchange_bytes(method, path, Some(body), IO_TIMEOUT, IO_TIMEOUT)?;
        self.interpret(method, path, &response)
    }

    /// [`Client::send`], returning the 2xx body exactly as it arrived
    /// (checked to be JSON), for `--json` (T10 §4.4 rule 2): parsing and
    /// re-serializing would reorder its keys.
    ///
    /// # Errors
    /// As [`Client::send`].
    pub(crate) fn send_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Vec<u8>, ClientError> {
        let response = self.exchange(method, path, body, IO_TIMEOUT)?;
        self.interpret(method, path, &response)?;
        Ok(response.body)
    }

    /// Sends one request and returns the raw response, checking only the
    /// transport and the API version. The whole response must arrive within
    /// `deadline`, so a peer that trickles one byte at a time cannot hold the
    /// CLI longer.
    ///
    /// # Errors
    /// As [`Client::send`], except that a non-2xx status is not an error.
    /// A connection closed before any byte of the answer is
    /// [`ClientError::EmptyResponse`].
    pub(crate) fn exchange(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        deadline: Duration,
    ) -> Result<HttpResponse, ClientError> {
        let body = encode(body)?;
        self.exchange_bytes(method, path, body.as_deref(), deadline, IO_TIMEOUT)
    }

    /// [`Client::exchange`] with the body as JSON bytes, waiting at most
    /// `idle` for any one read.
    fn exchange_bytes(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        deadline: Duration,
        idle: Duration,
    ) -> Result<HttpResponse, ClientError> {
        let started = Instant::now();
        let mut stream =
            self.open_request_bytes(method, path, body, Some(deadline.min(IO_TIMEOUT)))?;
        let mut raw = Vec::new();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let remaining = deadline.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(ClientError::Timeout {
                    target: self.target(),
                    action: "receive the whole response from",
                });
            }
            // macOS answers EINVAL once the peer has closed; the previous
            // (longer) timeout then simply stays in force.
            let _ = stream.set_read_timeout(Some(remaining.min(idle)));
            let read = match stream.read(&mut buffer) {
                Ok(read) => read,
                // A signal arrived (EINTR): keep waiting. A process that
                // handles signals (the gate) decides what the signal means;
                // the read itself has not failed.
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(source) => return Err(self.io_error("read the response from", source)),
            };
            if read == 0 {
                break;
            }
            raw.extend_from_slice(&buffer[..read]);
            if raw.len() as u64 > MAX_RESPONSE_BYTES {
                return Err(ClientError::Response(format!(
                    "the response from {} exceeds {} MiB; narrow the query",
                    self.target(),
                    MAX_RESPONSE_BYTES / (1024 * 1024)
                )));
            }
        }
        if raw.is_empty() {
            return Err(ClientError::EmptyResponse {
                target: self.target(),
            });
        }
        let response = parse_response(&raw).map_err(ClientError::Response)?;
        self.check_version(path, response.header(API_VERSION_HEADER))?;
        Ok(response)
    }

    /// Connects, writes the request and returns the stream positioned at the
    /// response, for callers that read the response incrementally.
    pub(crate) fn open_request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        read_timeout: Option<Duration>,
    ) -> Result<Stream, ClientError> {
        let body = encode(body)?;
        self.open_request_bytes(method, path, body.as_deref(), read_timeout)
    }

    /// [`Client::open_request`] with the body as JSON bytes.
    fn open_request_bytes(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        read_timeout: Option<Duration>,
    ) -> Result<Stream, ClientError> {
        validate_path(path).map_err(ClientError::Request)?;
        let head = match &self.transport {
            Transport::Unix { .. } => request_head(
                method.as_str(),
                path,
                "localhost",
                None,
                body.map(<[u8]>::len),
            ),
            Transport::Tcp {
                authority, token, ..
            } => request_head(
                method.as_str(),
                path,
                authority,
                Some(token),
                body.map(<[u8]>::len),
            ),
        };
        let mut stream = self.connect()?;
        stream
            .set_timeouts(read_timeout, IO_TIMEOUT)
            .map_err(|source| self.io_error("configure the connection to", source))?;
        stream
            .write_all(head.as_bytes())
            .and_then(|()| match body {
                Some(body) => stream.write_all(body),
                None => Ok(()),
            })
            .and_then(|()| stream.flush())
            .map_err(|source| self.io_error("send the request to", source))?;
        Ok(stream)
    }

    pub(crate) fn check_version(&self, path: &str, found: Option<&str>) -> Result<(), ClientError> {
        if path.starts_with("/v2/") && found != Some(API_VERSION) {
            return Err(ClientError::VersionMismatch {
                target: self.target(),
                found: found.map(str::to_owned),
            });
        }
        Ok(())
    }

    /// Turns a response into its JSON body or a [`ClientError::Http`].
    pub(crate) fn interpret(
        &self,
        method: Method,
        path: &str,
        response: &HttpResponse,
    ) -> Result<Value, ClientError> {
        if !(200..300).contains(&response.status) {
            let (code, message, details) = wire_error(&response.body);
            return Err(ClientError::Http(Box::new(HttpFailure {
                target: self.target(),
                request: format!("{} {}", method.as_str(), strip_query(path)),
                status: response.status,
                code,
                message,
                details,
            })));
        }
        if response.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&response.body).map_err(|error| {
            ClientError::Response(format!(
                "{} answered {} with a body that is not JSON ({error}): {}",
                self.target(),
                response.status,
                printable_prefix(&response.body)
            ))
        })
    }

    fn connect(&self) -> Result<Stream, ClientError> {
        match &self.transport {
            Transport::Unix { path } => connect_unix(path).map(Stream::Unix),
            Transport::Tcp { host, port, .. } => {
                let target = self.target();
                let addresses = (host.as_str(), *port).to_socket_addrs().map_err(|source| {
                    ClientError::Transport {
                        target: target.clone(),
                        action: "resolve",
                        source,
                    }
                })?;
                let mut last = None;
                for address in addresses {
                    match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
                        Ok(stream) => return Ok(Stream::Tcp(stream)),
                        Err(error) => last = Some(error),
                    }
                }
                Err(ClientError::Connect {
                    target,
                    source: last.unwrap_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "the host resolved to no addresses",
                        )
                    }),
                })
            }
        }
    }

    pub(crate) fn io_error(&self, action: &'static str, source: std::io::Error) -> ClientError {
        if matches!(
            source.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            ClientError::Timeout {
                target: self.target(),
                action,
            }
        } else {
            ClientError::Transport {
                target: self.target(),
                action,
                source,
            }
        }
    }
}

fn connect_unix(path: &Path) -> Result<UnixStream, ClientError> {
    let (sender, receiver) = mpsc::channel();
    let owned = path.to_path_buf();
    std::thread::spawn(move || {
        let _ = sender.send(UnixStream::connect(owned));
    });
    match receiver.recv_timeout(CONNECT_TIMEOUT) {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(source)) => Err(match source.kind() {
            std::io::ErrorKind::NotFound => ClientError::SocketMissing {
                path: path.to_path_buf(),
            },
            std::io::ErrorKind::ConnectionRefused => ClientError::NotListening {
                path: path.to_path_buf(),
            },
            _ => ClientError::Connect {
                target: path.display().to_string(),
                source,
            },
        }),
        Err(_) => Err(ClientError::Timeout {
            target: path.display().to_string(),
            action: "connect to",
        }),
    }
}

fn strip_query(path: &str) -> &str {
    path.split_once('?').map_or(path, |(path, _)| path)
}

/// The `{"error", "message", "details"}` envelope of every daemon failure
/// (00 §4.4).
fn wire_error(body: &[u8]) -> (Option<String>, Option<String>, Option<Value>) {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return (None, None, None);
    };
    let text = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .filter(|found| !found.is_empty())
    };
    (
        text("error"),
        text("message"),
        value
            .get("details")
            .filter(|details| !details.is_null())
            .cloned(),
    )
}

/// At most 200 bytes of `body`, with control characters escaped
/// (T10 §4.10).
pub(crate) fn printable_prefix(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(&body[..body.len().min(200)]);
    text.chars()
        .flat_map(char::escape_debug)
        .collect::<String>()
}

/// Every way a request can fail.
#[derive(Debug)]
pub(crate) enum ClientError {
    /// The socket path does not exist (exit 3).
    SocketMissing {
        path: PathBuf,
    },
    /// The socket exists but nothing listens (exit 3).
    NotListening {
        path: PathBuf,
    },
    Connect {
        target: String,
        source: std::io::Error,
    },
    Timeout {
        target: String,
        action: &'static str,
    },
    Transport {
        target: String,
        action: &'static str,
        source: std::io::Error,
    },
    Response(String),
    /// The daemon closed the connection before answering at all, as it does
    /// when it restarts during a long poll.
    EmptyResponse {
        target: String,
    },
    /// A streamed response ended without its terminator.
    StreamInterrupted {
        target: String,
        reason: String,
    },
    VersionMismatch {
        target: String,
        found: Option<String>,
    },
    Request(String),
    /// A non-2xx response. Boxed: it is the largest variant by far.
    Http(Box<HttpFailure>),
}

/// A non-2xx response, with the daemon's error envelope (00 §4.4).
#[derive(Debug)]
pub(crate) struct HttpFailure {
    pub(crate) target: String,
    /// `METHOD /path`, without the query string.
    pub(crate) request: String,
    pub(crate) status: u16,
    pub(crate) code: Option<String>,
    pub(crate) message: Option<String>,
    pub(crate) details: Option<Value>,
}

impl ClientError {
    /// The daemon's error code, for an HTTP failure.
    pub(crate) fn code(&self) -> Option<&str> {
        match self {
            Self::Http(failure) => failure.code.as_deref(),
            _ => None,
        }
    }

    pub(crate) fn status(&self) -> Option<u16> {
        match self {
            Self::Http(failure) => Some(failure.status),
            _ => None,
        }
    }

    /// Whether the daemon could not be reached at all.
    pub(crate) fn is_unreachable(&self) -> bool {
        matches!(
            self,
            Self::SocketMissing { .. } | Self::NotListening { .. } | Self::Connect { .. }
        ) || matches!(self, Self::Timeout { action, .. } if *action == "connect to")
    }

    /// Whether this is what a daemon restart looks like: unreachable, or the
    /// connection closed without an answer. A long-poll loop treats it as
    /// "no change" and polls again (T10 §4.10).
    pub(crate) fn may_be_restart(&self) -> bool {
        self.is_unreachable() || matches!(self, Self::EmptyResponse { .. })
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SocketMissing { path } => write!(
                formatter,
                "cannot find the control interface {}: andromedad is not running, or \
                 ANDROMEDA_SOCKET points at the wrong place. Run `andromeda doctor` first; if \
                 the daemon will not start, use `sudo andromeda rescue`",
                path.display()
            ),
            Self::NotListening { path } => write!(
                formatter,
                "the socket file {} exists but nothing is listening: andromedad has exited. \
                 Check the andromedad log, or run `sudo andromeda rescue`",
                path.display()
            ),
            Self::Connect { target, source } => {
                write!(
                    formatter,
                    "cannot connect to andromedad at {target}: {source}"
                )
            }
            Self::Timeout { target, action } => write!(
                formatter,
                "timed out trying to {action} andromedad at {target}; the daemon may be \
                 overloaded or stuck. Run `andromeda doctor`"
            ),
            Self::Transport {
                target,
                action,
                source,
            } => write!(
                formatter,
                "could not {action} andromedad at {target}: {source}"
            ),
            Self::Response(message) | Self::Request(message) => formatter.write_str(message),
            Self::EmptyResponse { target } => write!(
                formatter,
                "andromedad at {target} closed the connection without answering; it may have \
                 restarted. Retry, or run `andromeda doctor`"
            ),
            Self::StreamInterrupted { target, reason } => write!(
                formatter,
                "the stream from andromedad at {target} was interrupted ({reason}); the outcome \
                 of the operation is unknown, check the audit log"
            ),
            Self::VersionMismatch { target, found } => write!(
                formatter,
                "the CLI and andromedad do not match: this CLI ({}) speaks control API v{API_VERSION}, \
                 but {target} answered with API version {}. Install matching versions of \
                 andromeda and andromedad",
                env!("CARGO_PKG_VERSION"),
                found.as_deref().unwrap_or("(none)")
            ),
            Self::Http(failure) => {
                write!(
                    formatter,
                    "andromedad at {} refused {}: HTTP {}",
                    failure.target, failure.request, failure.status
                )?;
                if let Some(code) = &failure.code {
                    write!(formatter, " {code}")?;
                }
                if let Some(message) = &failure.message {
                    write!(formatter, " — {message}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect { source, .. } | Self::Transport { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! A real HTTP server on a real UNIX socket, so tests exercise the bytes
    //! this client puts on the wire rather than a stub that could agree with a
    //! wrong client. Until `andromedad` serves `/v2` on its socket (T04-2/T04-3)
    //! the routes are local test handlers that answer with the documented
    //! shapes and headers.

    use std::path::PathBuf;

    use axum::Router;
    use tempfile::TempDir;

    pub(crate) struct SocketServer {
        pub(crate) path: PathBuf,
        _dir: TempDir,
        _runtime: tokio::runtime::Runtime,
    }

    impl SocketServer {
        pub(crate) fn spawn(router: Router) -> Self {
            let dir = TempDir::new().expect("socket dir");
            let path = dir.path().join("andromedad.sock");
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            let listener = runtime
                .block_on(async { tokio::net::UnixListener::bind(&path).expect("bind socket") });
            runtime.spawn(async move {
                axum::serve(listener, router).await.expect("serve");
            });
            Self {
                path,
                _dir: dir,
                _runtime: runtime,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Bytes;
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::{delete, get, post, put};
    use serde_json::json;

    use super::testing::SocketServer;
    use super::*;

    fn v2(status: StatusCode, body: Value) -> impl IntoResponse {
        (
            status,
            [(
                header::HeaderName::from_static("x-andromeda-api-version"),
                "2",
            )],
            axum::Json(body),
        )
    }

    /// Echoes what arrived, so tests can assert on the request bytes.
    async fn echo(headers: HeaderMap, body: Bytes) -> impl IntoResponse {
        let seen: serde_json::Map<String, Value> = headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    Value::String(value.to_str().unwrap_or("").to_owned()),
                )
            })
            .collect();
        v2(
            StatusCode::OK,
            json!({"headers": seen, "body": String::from_utf8_lossy(&body)}),
        )
    }

    fn router() -> Router {
        Router::new()
            .route(
                "/v2/whoami",
                get(|| async { v2(StatusCode::OK, json!({"principal":"operator","uid":0,"listener":"control"})) }),
            )
            .route("/v2/echo", post(echo))
            .route("/v2/secrets/{name}", put(echo).delete(echo))
            .route(
                "/v2/forbidden",
                get(|| async {
                    v2(
                        StatusCode::FORBIDDEN,
                        json!({"error":"forbidden","message":"needs operator","details":{"required":["operator"]}}),
                    )
                }),
            )
            .route("/v2/old", get(|| async { axum::Json(json!({"ok": true})) }))
            .route(
                "/v2/not-json",
                get(|| async {
                    (
                        [(header::HeaderName::from_static("x-andromeda-api-version"), "2")],
                        "<html>\x1b[2J oops</html>",
                    )
                }),
            )
            .route(
                "/v2/gone",
                delete(|| async {
                    (
                        StatusCode::NO_CONTENT,
                        [(header::HeaderName::from_static("x-andromeda-api-version"), "2")],
                    )
                }),
            )
    }

    #[test]
    fn requests_travel_over_the_socket_without_credentials() {
        let server = SocketServer::spawn(router());
        let client = Client::unix(&server.path);
        let whoami = client
            .send(Method::Get, "/v2/whoami", None)
            .expect("whoami");
        assert_eq!(whoami["principal"], "operator");

        let echoed = client
            .send(
                Method::Post,
                "/v2/echo",
                Some(&json!({"decision": "approve"})),
            )
            .expect("post");
        let headers = &echoed["headers"];
        assert_eq!(headers["host"], "localhost");
        assert_eq!(headers["content-type"], "application/json");
        assert_eq!(headers["connection"], "close");
        assert!(
            headers["user-agent"]
                .as_str()
                .unwrap()
                .starts_with("andromeda-cli/")
        );
        assert!(
            headers.get("authorization").is_none(),
            "no token on the socket: {headers}"
        );
        assert_eq!(echoed["body"], "{\"decision\":\"approve\"}");
    }

    #[test]
    fn put_and_delete_are_supported() {
        let server = SocketServer::spawn(router());
        let client = Client::unix(&server.path);
        let put = client
            .send(
                Method::Put,
                "/v2/secrets/openai_api_key",
                Some(&json!({"source": "tty"})),
            )
            .expect("put");
        assert_eq!(put["body"], "{\"source\":\"tty\"}");
        let deleted = client
            .send(Method::Delete, "/v2/secrets/openai_api_key", None)
            .expect("delete");
        assert!(deleted["headers"].get("content-length").is_none());
        assert_eq!(
            client.send(Method::Delete, "/v2/gone", None).expect("204"),
            Value::Null
        );
    }

    /// Serves one canned response on a fresh socket and returns its path.
    pub(super) fn canned(response: &'static [u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("canned.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(response);
            }
        });
        (dir, path)
    }

    #[test]
    fn chunked_responses_are_decoded() {
        let (_dir, path) = canned(
            b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n2\r\n1}\r\n0\r\n\r\n",
        );
        let client = Client::unix(&path);
        assert_eq!(
            client.send(Method::Get, "/v2/stream", None).unwrap(),
            json!({"a": 1})
        );
    }

    #[test]
    fn errors_carry_the_wire_code_message_and_details() {
        let server = SocketServer::spawn(router());
        let client = Client::unix(&server.path);
        let error = client
            .send(Method::Get, "/v2/forbidden?x=1", None)
            .unwrap_err();
        assert_eq!(error.status(), Some(403));
        assert_eq!(error.code(), Some("forbidden"));
        let ClientError::Http(failure) = &error else {
            panic!("{error:?}")
        };
        assert_eq!(
            failure.details.as_ref().unwrap()["required"],
            json!(["operator"])
        );
        assert_eq!(
            failure.request, "GET /v2/forbidden",
            "the query is not echoed"
        );
        assert!(error.to_string().contains("needs operator"));
    }

    #[test]
    fn a_v2_response_without_the_version_header_is_a_mismatch() {
        let server = SocketServer::spawn(router());
        let client = Client::unix(&server.path);
        let error = client.send(Method::Get, "/v2/old", None).unwrap_err();
        assert!(
            matches!(error, ClientError::VersionMismatch { found: None, .. }),
            "{error:?}"
        );
        assert!(error.to_string().contains("do not match"));
    }

    #[test]
    fn a_non_json_body_is_reported_escaped_and_truncated() {
        let server = SocketServer::spawn(router());
        let client = Client::unix(&server.path);
        let error = client.send(Method::Get, "/v2/not-json", None).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("not JSON"), "{message}");
        assert!(
            !message.contains('\x1b'),
            "terminal escapes are escaped: {message:?}"
        );
        assert!(message.contains("\\u{1b}"), "{message}");
    }

    #[test]
    fn a_missing_socket_and_a_dead_socket_are_told_apart() {
        let dir = tempfile::TempDir::new().unwrap();
        let missing = Client::unix(dir.path().join("absent.sock"));
        let error = missing.send(Method::Get, "/v2/health", None).unwrap_err();
        assert!(
            matches!(error, ClientError::SocketMissing { .. }),
            "{error:?}"
        );
        assert!(error.is_unreachable());
        assert!(error.to_string().contains("andromeda doctor"));

        // A socket file with no listener: bound, never listening, so the
        // connect is refused even while a child another test thread forked
        // still holds a copy of the descriptor (a listener bound and
        // dropped would accept it until that child's exec).
        let stale = dir.path().join("stale.sock");
        let socket = rustix::net::socket(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            None,
        )
        .unwrap();
        rustix::net::bind(&socket, &rustix::net::SocketAddrUnix::new(&stale).unwrap()).unwrap();
        let error = Client::unix(&stale)
            .send(Method::Get, "/v2/health", None)
            .unwrap_err();
        assert!(
            matches!(error, ClientError::NotListening { .. }),
            "{error:?}"
        );
        assert!(error.is_unreachable());
    }

    #[test]
    fn hostile_paths_are_refused_before_connecting() {
        let client = Client::unix("/nonexistent/andromedad.sock");
        let error = client
            .send(Method::Get, "/v2/x HTTP/1.1\r\nHost: evil", None)
            .unwrap_err();
        assert!(matches!(error, ClientError::Request(_)), "{error:?}");
    }

    #[test]
    fn the_token_never_appears_in_debug_output() {
        let client = Client::tcp(
            "127.0.0.1".into(),
            7777,
            "127.0.0.1:7777".into(),
            "secret-token-value".into(),
        )
        .unwrap();
        let rendered = format!("{client:?}");
        assert!(!rendered.contains("secret-token-value"), "{rendered}");
        assert_eq!(client.target(), "http://127.0.0.1:7777");
    }

    #[test]
    fn the_default_socket_is_the_layout_default() {
        assert!(default_socket().ends_with("andromedad.sock"));
    }

    /// Review of #111: oversized responses are an error, not a truncation.
    #[test]
    fn a_response_over_64_mib_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("big.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\n\r\n");
                let chunk = vec![b' '; 1024 * 1024];
                for _ in 0..=64 {
                    if stream.write_all(&chunk).is_err() {
                        return;
                    }
                }
            }
        });
        let error = Client::unix(&path)
            .send(Method::Get, "/v2/audit", None)
            .unwrap_err();
        assert!(error.to_string().contains("exceeds 64 MiB"), "{error}");
    }

    /// Review of #111: a peer that trickles bytes cannot hold the CLI past
    /// the overall deadline, even though every single read succeeds.
    #[test]
    fn a_trickling_peer_hits_the_overall_deadline() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("slow.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer);
                for byte in b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\n" {
                    if stream.write_all(&[*byte]).is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        });
        let started = Instant::now();
        let error = Client::unix(&path)
            .exchange(Method::Get, "/v2/x", None, Duration::from_millis(400))
            .unwrap_err();
        assert!(matches!(error, ClientError::Timeout { .. }), "{error:?}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    /// #306 review: an answer that is silent longer than a read may wait
    /// fails [`Client::exchange`]'s idle limit, and arrives through
    /// [`Client::send_within`], whose reads may wait the whole deadline.
    #[test]
    fn a_long_silent_answer_arrives_within_its_deadline() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("slow.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                std::thread::spawn(move || {
                    let mut buffer = [0u8; 4096];
                    let _ = stream.read(&mut buffer);
                    std::thread::sleep(Duration::from_millis(600));
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\n\
                          Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
                    );
                });
            }
        });
        let client = Client::unix(&path);
        let error = client
            .exchange_bytes(
                Method::Post,
                "/v2/x",
                None,
                Duration::from_secs(5),
                Duration::from_millis(200),
            )
            .unwrap_err();
        assert!(
            matches!(
                error,
                ClientError::Timeout { .. } | ClientError::Transport { .. }
            ),
            "{error:?}"
        );
        let answer = client
            .send_within(Method::Post, "/v2/x", None, Duration::from_secs(5))
            .unwrap();
        assert_eq!(answer, serde_json::json!({}));
    }

    #[test]
    fn error_excerpts_are_capped_at_200_bytes() {
        let long = "x".repeat(500);
        assert_eq!(printable_prefix(long.as_bytes()).len(), 200);
        assert_eq!(printable_prefix(b"\x1b[0m"), "\\u{1b}[0m");
    }

    #[test]
    fn the_tcp_transport_only_carries_a_token_to_loopback() {
        for host in ["example.com", "10.0.0.1", "[::2]"] {
            assert!(
                Client::tcp(
                    host.into(),
                    7777,
                    format!("{host}:7777"),
                    "t0ken-value".into()
                )
                .is_err(),
                "{host}"
            );
        }
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            assert!(
                Client::tcp(
                    host.into(),
                    7777,
                    format!("{host}:7777"),
                    "t0ken-value".into()
                )
                .is_ok(),
                "{host}"
            );
        }
        assert!(
            Client::tcp(
                "127.0.0.1".into(),
                7777,
                "127.0.0.1:7777".into(),
                "t\r\nX-Evil: 1".into()
            )
            .is_err()
        );
    }
}
