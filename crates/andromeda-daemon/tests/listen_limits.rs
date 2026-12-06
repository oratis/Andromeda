#![cfg(unix)]
//! T04 §4.13 on the UNIX listeners: a connection beyond the shared cap, or
//! beyond the cap of its peer UID, is closed when it is accepted, and a
//! connection that sends nothing is closed after the idle timeout, freeing
//! its slot (#193 review).

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use andromeda_daemon::listen::{self, ConnLimits};
use axum::Router;
use axum::routing::get;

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
    let router = Router::new().route("/x", get(|| async { "ok" }));
    let limits = Arc::clone(limits);
    tokio::spawn(async move {
        listen::serve_unix_limited(std_listener, router, std::future::pending(), limits).await
    });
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
