#![cfg(unix)]
//! T04 §4.13 on the UNIX listeners: a connection beyond the cap is closed
//! when it is accepted, and a connection that sends nothing is closed after
//! the idle timeout, freeing its slot (#193 review).

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use andromeda_daemon::listen::{self, LimitedListener};
use axum::Router;
use axum::routing::get;

/// Bytes the server sends before closing, read on a blocking thread.
async fn read_all(stream: UnixStream) -> Vec<u8> {
    tokio::task::spawn_blocking(move || {
        let mut stream = stream;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut out = Vec::new();
        let _ = stream.read_to_end(&mut out);
        out
    })
    .await
    .unwrap()
}

fn serve(path: &Path, max: usize, idle: Duration) {
    let std_listener = listen::bind_socket(path, 0o666).unwrap();
    let listener = LimitedListener::new(
        tokio::net::UnixListener::from_std(std_listener).unwrap(),
        max,
        idle,
    );
    let router = Router::new().route("/x", get(|| async { "ok" }));
    tokio::spawn(async move { axum::serve(listener, router).await });
}

fn socket(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("s.sock")
}

#[tokio::test]
async fn connections_beyond_the_cap_are_closed_and_idle_ones_time_out() {
    let dir = tempfile::tempdir().unwrap();
    let path = socket(&dir);
    serve(&path, 1, Duration::from_millis(300));
    // The first connection takes the only slot and sends nothing.
    let idle = UnixStream::connect(&path).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    // The second is closed at once: no bytes, end of stream.
    let mut over = UnixStream::connect(&path).unwrap();
    let _ = over.write_all(b"GET /x HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n");
    assert_eq!(read_all(over).await, b"");
    // The idle one is closed after the timeout, which frees the slot.
    assert_eq!(read_all(idle).await, b"");
    let mut next = UnixStream::connect(&path).unwrap();
    next.write_all(b"GET /x HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n")
        .unwrap();
    let answer = String::from_utf8(read_all(next).await).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}
