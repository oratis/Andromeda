//! UNIX socket listeners and per-connection identification (T04 §4.4, §4.12).

use std::future::Future;
use std::io;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use andromeda_core::Principal;
use axum::body::{Body, Bytes};
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::serve::IncomingStream;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

use crate::accounts::ResolvedAccounts;
use crate::peer::{IdentifyError, ListenerKind, PeerCred, identify};
use crate::startup::{StartupFailure, Step};

/// Credentials captured when a UNIX socket connection is accepted.
#[derive(Debug, Clone, Copy)]
pub struct UdsPeer(pub Option<PeerCred>);

impl Connected<IncomingStream<'_, UnixListener>> for UdsPeer {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        Self(stream.io().peer_cred().ok().map(PeerCred::from))
    }
}

/// What a [`LimitedStream`]'s connection tells each of its requests: the
/// peer, and the connection's [`Activity`]. [`watched`] takes it off the
/// request and leaves the [`UdsPeer`] the other layers read.
#[derive(Debug, Clone)]
struct LimitedPeer {
    peer: UdsPeer,
    activity: Arc<Activity>,
}

impl Connected<IncomingStream<'_, LimitedListener>> for LimitedPeer {
    fn connect_info(stream: IncomingStream<'_, LimitedListener>) -> Self {
        let stream = stream.io();
        Self {
            peer: UdsPeer(stream.stream.peer_cred().ok().map(PeerCred::from)),
            activity: Arc::clone(&stream.activity),
        }
    }
}

/// Most connections one listener serves at once (T04 §4.13); a connection
/// beyond it is closed as soon as it is accepted.
pub const MAX_CONNECTIONS: usize = 256;

/// A connection that waits for its client for this long, with no bytes in
/// either direction, is closed (T04 §4.13): a client that sends no request,
/// sends one too slowly, or does not take its answer. While the kernel
/// works on a request the client has nothing to send, so the time does not
/// count ([`Activity`]): an apply, a long poll and a stream with nothing to
/// say yet are not cut.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether a connection's silence is the kernel's: how many of its requests
/// are being worked on now, and when the last of them stopped being so.
#[derive(Debug, Default)]
struct Activity(Mutex<Work>);

#[derive(Debug, Default)]
struct Work {
    running: usize,
    ended: Option<Instant>,
}

impl Activity {
    fn work(&self) -> MutexGuard<'_, Work> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The kernel works on a request of this connection until the
    /// [`Working`] is dropped.
    fn begin(self: &Arc<Self>) -> Working {
        self.work().running += 1;
        Working(Arc::clone(self))
    }

    /// Until when a connection whose idle timeout just fired is kept:
    /// `None` when it was the client's turn all along.
    fn keep_until(&self, idle: Duration) -> Option<Instant> {
        let now = Instant::now();
        let work = self.work();
        if work.running > 0 {
            return Some(now + idle);
        }
        work.ended
            .map(|ended| ended + idle)
            .filter(|until| *until > now)
    }
}

/// One request being worked on ([`Activity::begin`]).
#[derive(Debug)]
struct Working(Arc<Activity>);

impl Drop for Working {
    fn drop(&mut self) {
        let mut work = self.0.work();
        work.running -= 1;
        work.ended = Some(Instant::now());
    }
}

/// Whose turn it is in one request, from its head until its answer's head:
/// the kernel's, except while the handler waits for more of the body.
#[derive(Debug)]
struct Handling {
    activity: Arc<Activity>,
    working: Mutex<Option<Working>>,
}

impl Handling {
    fn of(activity: &Arc<Activity>) -> Arc<Self> {
        Arc::new(Self {
            activity: Arc::clone(activity),
            working: Mutex::new(Some(activity.begin())),
        })
    }

    fn working(&self) -> MutexGuard<'_, Option<Working>> {
        self.working.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn kernels_turn(&self) {
        self.working().get_or_insert_with(|| self.activity.begin());
    }

    fn clients_turn(&self) {
        *self.working() = None;
    }
}

/// A request's body: waiting for more of it is the client's turn. The
/// handler may keep it past the answer's head, hence the [`Weak`].
struct RequestBody {
    body: Body,
    handling: Weak<Handling>,
}

impl http_body::Body for RequestBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if let Some(handling) = self.handling.upgrade() {
            if frame.is_pending() {
                handling.clients_turn();
            } else {
                handling.kernels_turn();
            }
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

impl Drop for RequestBody {
    /// Read to its end, or given up: nothing more is asked of the client.
    fn drop(&mut self) {
        if let Some(handling) = self.handling.upgrade() {
            handling.kernels_turn();
        }
    }
}

/// An answer's body: while it has nothing to send yet (a stream) it is the
/// kernel's turn; once a frame is there, the client's, to take it.
struct AnswerBody {
    body: Body,
    activity: Arc<Activity>,
    working: Option<Working>,
}

impl http_body::Body for AnswerBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        let this = &mut *self;
        let frame = Pin::new(&mut this.body).poll_frame(cx);
        if frame.is_ready() {
            this.working = None;
        } else if this.working.is_none() {
            this.working = Some(this.activity.begin());
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// The outermost layer of a limited listener: each request marks its
/// connection as the kernel's turn while it is worked on ([`Activity`]).
async fn watched(mut request: Request, next: Next) -> Response {
    let Some(ConnectInfo(LimitedPeer { peer, activity })) = request
        .extensions_mut()
        .remove::<ConnectInfo<LimitedPeer>>()
    else {
        return next.run(request).await;
    };
    request.extensions_mut().insert(ConnectInfo(peer));
    let handling = Handling::of(&activity);
    let request = request.map(|body| {
        Body::new(RequestBody {
            body,
            handling: Arc::downgrade(&handling),
        })
    });
    let answer = next.run(request).await;
    drop(handling);
    answer.map(|body| {
        Body::new(AnswerBody {
            body,
            activity,
            working: None,
        })
    })
}

/// The connection budget all listeners of one daemon share (T04 §4.13:
/// `limits.max_connections` in total), with a cap per peer UID so one local
/// account cannot hold every slot of the 0666 control socket.
#[derive(Debug)]
pub struct ConnLimits {
    permits: Arc<Semaphore>,
    per_uid: std::sync::Mutex<std::collections::HashMap<u32, usize>>,
    per_uid_max: usize,
    idle: Duration,
}

impl ConnLimits {
    /// `total` connections at once, a quarter of them (at least one) per
    /// peer UID.
    #[must_use]
    pub fn new(total: usize, idle: Duration) -> Arc<Self> {
        Self::with_per_uid(total, (total / 4).max(1), idle)
    }

    #[must_use]
    pub fn with_per_uid(total: usize, per_uid_max: usize, idle: Duration) -> Arc<Self> {
        Arc::new(Self {
            permits: Arc::new(Semaphore::new(total)),
            per_uid: std::sync::Mutex::new(std::collections::HashMap::new()),
            per_uid_max,
            idle,
        })
    }

    fn per_uid(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<u32, usize>> {
        self.per_uid
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A slot for a connection from `uid`, if both caps allow it.
    fn admit(self: &Arc<Self>, uid: u32) -> Option<Slot> {
        let mut counts = self.per_uid();
        let count = counts.entry(uid).or_default();
        if *count >= self.per_uid_max {
            return None;
        }
        let permit = Arc::clone(&self.permits).try_acquire_owned().ok()?;
        *count += 1;
        Some(Slot {
            limits: Arc::clone(self),
            uid,
            _permit: permit,
        })
    }
}

/// One admitted connection's place in both caps, given back on drop.
struct Slot {
    limits: Arc<ConnLimits>,
    uid: u32,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut counts = self.limits.per_uid();
        if let Some(count) = counts.get_mut(&self.uid) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.uid);
            }
        }
    }
}

/// A UNIX listener under a shared [`ConnLimits`], with an idle timeout per
/// connection.
pub struct LimitedListener {
    inner: UnixListener,
    limits: Arc<ConnLimits>,
}

impl LimitedListener {
    #[must_use]
    pub fn new(inner: UnixListener, limits: Arc<ConnLimits>) -> Self {
        Self { inner, limits }
    }
}

impl axum::serve::Listener for LimitedListener {
    type Io = LimitedStream;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = match self.inner.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    // EMFILE and the like: wait instead of spinning.
                    tracing::warn!(%error, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            // A peer whose credentials cannot be read shares one bucket.
            let uid = stream.peer_cred().map_or(u32::MAX, |c| c.uid());
            if let Some(slot) = self.limits.admit(uid) {
                let idle = self.limits.idle;
                return (
                    LimitedStream {
                        stream,
                        _slot: slot,
                        idle,
                        deadline: Box::pin(tokio::time::sleep(idle)),
                        activity: Arc::default(),
                    },
                    addr,
                );
            }
            tracing::warn!(uid, "connection limit reached; closing a new connection");
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// One accepted connection: it holds a slot of the cap until dropped, and
/// fails a read once nothing moved for the idle timeout while it was the
/// client's turn.
pub struct LimitedStream {
    stream: UnixStream,
    _slot: Slot,
    idle: Duration,
    deadline: Pin<Box<Sleep>>,
    activity: Arc<Activity>,
}

impl LimitedStream {
    fn active(&mut self) {
        let next = Instant::now() + self.idle;
        self.deadline.as_mut().reset(next);
    }
}

impl AsyncRead for LimitedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match Pin::new(&mut this.stream).poll_read(cx, buf) {
            Poll::Ready(result) => {
                this.active();
                Poll::Ready(result)
            }
            Poll::Pending => {
                while this.deadline.as_mut().poll(cx).is_ready() {
                    let Some(until) = this.activity.keep_until(this.idle) else {
                        return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                    };
                    this.deadline.as_mut().reset(until);
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for LimitedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let written = Pin::new(&mut this.stream).poll_write(cx, buf);
        if matches!(written, Poll::Ready(Ok(n)) if n > 0) {
            this.active();
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Who is calling, attached to every request that passed identification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    pub principal: Principal,
    pub uid: Option<u32>,
    pub listener: ListenerKind,
    /// The peer's PID at accept, for the origin check of a decision
    /// (F04 §6.2.2); never part of the rate limiter's key.
    pub pid: Option<i32>,
    /// That process's start time at accept: the origin check refuses a PID
    /// another process has taken since.
    pub pid_start: Option<u64>,
}

/// Shared state of the identification layer for one listener.
#[derive(Debug)]
pub struct Identifier {
    pub listener: ListenerKind,
    pub accounts: Arc<ResolvedAccounts>,
}

/// Middleware: identify the peer, or answer 401 `principal_unknown` before any
/// other layer or handler runs.
pub async fn identify_caller(
    State(identifier): State<Arc<Identifier>>,
    mut request: Request,
    next: Next,
) -> Response {
    // A listener without peer credentials (TCP, or no connect info at all) is
    // identified with none, which the table maps to `principal_unknown`.
    let cred = request
        .extensions()
        .get::<ConnectInfo<UdsPeer>>()
        .and_then(|info| info.0.0);
    match identify(identifier.listener, cred.as_ref(), &identifier.accounts) {
        Ok(principal) => {
            request.extensions_mut().insert(Caller {
                principal,
                uid: cred.map(|c| c.uid),
                listener: identifier.listener,
                pid: cred.and_then(|c| c.pid),
                pid_start: cred.and_then(|c| c.pid_start),
            });
            next.run(request).await
        }
        Err(error) => principal_unknown(&error),
    }
}

/// The 401 body for an unidentified caller (00 §4.4).
#[must_use]
pub fn principal_unknown(error: &IdentifyError) -> Response {
    tracing::debug!(%error, "refusing an unidentified peer");
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(json!({
            "error": "principal_unknown",
            "message": "the caller could not be identified as an Andromeda principal",
        })),
    )
        .into_response()
}

/// Bind a UNIX socket and set its mode (0666 for the control socket: access
/// control is per peer credential, not per file mode).
///
/// A leftover socket that nobody listens on is replaced. A live socket, or a
/// path that is not a socket, is never removed.
///
/// # Errors
/// `socket_in_use` when another process serves the path, the path is not a
/// socket, or binding fails.
pub fn bind_socket(
    path: &Path,
    mode: u32,
) -> Result<std::os::unix::net::UnixListener, StartupFailure> {
    let in_use = |message: String| {
        StartupFailure::new(
            Step::Listeners,
            "socket_in_use",
            message,
            "stop the other andromedad, or remove the stale path if nothing owns it",
        )
    };
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_socket() => {
            return Err(in_use(format!(
                "{} exists and is not a socket; refusing to replace it",
                path.display()
            )));
        }
        Ok(_) => match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => {
                return Err(in_use(format!(
                    "{} is in use by another process",
                    path.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(path)
                    .map_err(|e| in_use(format!("cannot remove stale {}: {e}", path.display())))?;
            }
            Err(e) => {
                return Err(in_use(format!("cannot probe {}: {e}", path.display())));
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(in_use(format!("cannot inspect {}: {e}", path.display()))),
    }
    let listener = std::os::unix::net::UnixListener::bind(path)
        .map_err(|e| in_use(format!("cannot listen on {}: {e}", path.display())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| in_use(format!("cannot set the mode of {}: {e}", path.display())))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| in_use(format!("cannot configure {}: {e}", path.display())))?;
    Ok(listener)
}

/// Serve `router` on a bound UNIX listener with per-connection credentials.
///
/// # Errors
/// I/O errors from the runtime.
pub async fn serve_unix(
    listener: std::os::unix::net::UnixListener,
    router: axum::Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    serve_unix_limited(
        listener,
        router,
        shutdown,
        ConnLimits::new(MAX_CONNECTIONS, IDLE_TIMEOUT),
    )
    .await
}

/// [`serve_unix`] under connection limits shared with other listeners.
///
/// # Errors
/// I/O errors from the runtime.
pub async fn serve_unix_limited(
    listener: std::os::unix::net::UnixListener,
    router: axum::Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    limits: Arc<ConnLimits>,
) -> std::io::Result<()> {
    let listener = LimitedListener::new(UnixListener::from_std(listener)?, limits);
    let router = router.layer(axum::middleware::from_fn(watched));
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<LimitedPeer>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
