//! Accept loops for the provider listener (TLS or plain) and the control
//! listener.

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

/// Serve `app` over TLS. Failed handshakes are dropped silently.
///
/// # Errors
/// Accepting a connection failed.
pub async fn tls(
    listener: TcpListener,
    app: axum::Router,
    acceptor: TlsAcceptor,
) -> std::io::Result<()> {
    loop {
        let (tcp, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let service = TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            if let Ok(stream) = acceptor.accept(tcp).await {
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            }
        });
    }
}
