#![cfg(unix)]
//! T04 §4.13 on the UNIX listeners: a connection beyond the shared cap, or
//! beyond the cap of its peer UID, is closed when it is accepted, and a
//! connection that sends nothing is closed after the idle timeout, freeing
//! its slot (#193 review). The timeout is the client's: a request being
//! worked on is not cut, however long it takes.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use andromeda_daemon::listen::{self, ConnLimits};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::routing::{get, post};

/// Connect with a read timeout set at once: macOS refuses to set it on a
/// socket the server already closed (EINVAL).
fn connect(path: &Path) -> UnixStream {
    let stream = UnixStream::connect(path).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    stream
}

/// Bytes the server sends before closing, read on a blocking thread.
async fn read_all(stream: UnixStream) -> Vec<u8> {
    tokio::task::spawn_blocking(move || {
        let mut stream = stream;
        let mut out = Vec::new();
        let _ = stream.read_to_end(&mut out);
        out
    })
    .await
    .unwrap()
}

fn serve(path: &Path, limits: &Arc<ConnLimits>) {
    let std_listener = listen::bind_socket(path, 0o666).unwrap();
    let router = Router::new()
        .route("/x", get(|| async { "ok" }))
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(IDLE * 5).await;
                "done"
            }),
        )
        .route(
            "/slow",
            post(|body: Bytes| async move {
                tokio::time::sleep(IDLE * 5).await;
                format!("done with {}", body.len())
            }),
        )
        .route(
            "/quiet",
            get(|| async {
                Body::new(Quiet {
                    left: 3,
                    wait: None,
                })
            }),
        )
        .route("/large", get(|| async { vec![b'x'; LARGE] }));
    let limits = Arc::clone(limits);
    tokio::spawn(async move {
        listen::serve_unix_limited(std_listener, router, std::future::pending(), limits).await
    });
}

/// The idle timeout of the tests below: the handlers of `/slow` and
/// `/quiet` are silent for five times as long.
const IDLE: Duration = Duration::from_millis(200);

/// More than the socket's buffers and hyper's hold.
const LARGE: usize = 32 * 1024 * 1024;

/// `left` lines, each after a silence longer than the idle timeout.
struct Quiet {
    left: u8,
    wait: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl http_body::Body for Quiet {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        let wait = self
            .wait
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(IDLE * 3)));
        std::task::ready!(wait.as_mut().poll(cx));
        self.wait = None;
        self.left -= 1;
        Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from_static(
            b"line\n",
        )))))
    }
}

async fn ask(path: &Path) -> String {
    let mut stream = connect(path);
    let _ = stream.write_all(b"GET /x HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n");
    String::from_utf8(read_all(stream).await).unwrap()
}

#[tokio::test]
async fn connections_beyond_the_cap_are_closed_and_idle_ones_time_out() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.sock");
    serve(
        &path,
        &ConnLimits::with_per_uid(1, 1, Duration::from_millis(300)),
    );
    // The first connection takes the only slot and sends nothing.
    let idle = connect(&path);
    tokio::time::sleep(Duration::from_millis(50)).await;
    // The second is closed at once: no bytes, end of stream.
    assert_eq!(ask(&path).await, "");
    // The idle one is closed after the timeout, which frees the slot.
    assert_eq!(read_all(idle).await, b"");
    assert!(ask(&path).await.starts_with("HTTP/1.1 200"));
}

/// A request being worked on is not idle: its answer comes after five
/// times the timeout, whether it had a body or not. Before, the connection
/// was closed under it, and the handler dropped with it.
#[tokio::test]
async fn a_request_being_worked_on_outlives_the_idle_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.sock");
    serve(&path, &ConnLimits::with_per_uid(8, 8, IDLE));
    let requests: [(&[u8], &str); 2] = [
        (
            b"GET /slow HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n",
            "done",
        ),
        (
            b"POST /slow HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\
              Content-Length: 4\r\n\r\nbody",
            "done with 4",
        ),
    ];
    for (request, want) in requests {
        let mut stream = connect(&path);
        stream.write_all(request).unwrap();
        let answer = String::from_utf8(read_all(stream).await).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{want}: {answer:?}");
        assert!(answer.ends_with(want), "{want}: {answer:?}");
    }
}

/// A stream with nothing to say for longer than the timeout goes on to its
/// end.
#[tokio::test]
async fn a_quiet_stream_outlives_the_idle_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.sock");
    serve(&path, &ConnLimits::with_per_uid(8, 8, IDLE));
    let mut stream = connect(&path);
    stream
        .write_all(b"GET /quiet HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n")
        .unwrap();
    let answer = String::from_utf8(read_all(stream).await).unwrap();
    assert_eq!(answer.matches("line\n").count(), 3, "{answer:?}");
    assert!(answer.ends_with("0\r\n\r\n"), "to its end: {answer:?}");
}

/// The exemption is the kernel's own time only. A client that stops
/// half-way through a head or a body, asks nothing more after its answer,
/// or does not take its answer, is closed after the timeout as before.
#[tokio::test]
async fn a_client_that_keeps_the_kernel_waiting_is_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.sock");
    serve(&path, &ConnLimits::with_per_uid(8, 8, IDLE));
    let cases: [(&str, &[u8]); 3] = [
        ("half a head", b"POST /slow HTTP/1.1\r\nHost: l\r\n"),
        (
            "half a body",
            b"POST /slow HTTP/1.1\r\nHost: l\r\nContent-Length: 10\r\n\r\nhal",
        ),
        ("no next request", b"GET /slow HTTP/1.1\r\nHost: l\r\n\r\n"),
    ];
    for (what, sent) in cases {
        let mut stream = connect(&path);
        stream.write_all(sent).unwrap();
        let begun = Instant::now();
        let answer = String::from_utf8(read_all(stream).await).unwrap();
        let took = begun.elapsed();
        let answered = answer.contains("done");
        assert_eq!(answered, what == "no next request", "{what}: {answer:?}");
        let most = if answered { IDLE * 5 } else { Duration::ZERO } + IDLE * 8;
        assert!(took < most, "{what}: closed after {took:?}");
    }
    // Nothing read for ten timeouts, then all there is: not the whole.
    let mut stream = connect(&path);
    stream
        .write_all(b"GET /large HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n")
        .unwrap();
    tokio::time::sleep(IDLE * 10).await;
    let taken = read_all(stream).await.len();
    assert!(taken < LARGE, "the connection was closed: {taken} bytes");
}

/// One peer UID holds at most its share, even with room left in total;
/// the budget is shared by every listener that uses the same limits.
#[tokio::test]
async fn one_account_cannot_take_every_slot() {
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("c.sock");
    let viewer = dir.path().join("v.sock");
    let limits = ConnLimits::with_per_uid(8, 2, Duration::from_secs(30));
    serve(&control, &limits);
    serve(&viewer, &limits);
    let first = connect(&control);
    let second = connect(&viewer);
    tokio::time::sleep(Duration::from_millis(50)).await;
    // This test's UID already holds its two slots across both listeners.
    assert_eq!(ask(&control).await, "");
    assert_eq!(ask(&viewer).await, "");
    drop(first);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(ask(&control).await.starts_with("HTTP/1.1 200"));
    drop(second);
}
