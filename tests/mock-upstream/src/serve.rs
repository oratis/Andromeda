//! Accept loops for the provider listener (TLS or plain) and the control
//! listener. Both speak HTTP/1.1 only, like the gateway's upstream client
//! (T05 §4.6.6) and the ALPN the TLS configuration offers.

use std::convert::Infallible;
use std::time::Duration;

use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Serve `app` over plain HTTP.
///
/// # Errors
/// The listener failed.
pub async fn plain(listener: TcpListener, app: axum::Router) -> std::io::Result<()> {
    axum::serve(listener, app).await
}

/// Serve `app` over TLS until the task is dropped. A failed accept (for
/// example too many open files) is reported and retried, not fatal; failed
/// handshakes are dropped silently.
pub async fn tls(listener: TcpListener, app: axum::Router, acceptor: TlsAcceptor) -> Infallible {
    loop {
        let tcp = match listener.accept().await {
            Ok((tcp, _)) => tcp,
            Err(e) => {
                eprintln!("andromeda-mock-upstream: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let service = TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            if let Ok(stream) = acceptor.accept(tcp).await {
                let _ = auto::Builder::new(TokioExecutor::new())
                    .http1_only()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            }
        });
    }
}
