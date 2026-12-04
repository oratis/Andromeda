//! UNIX socket listeners and per-connection identification (T04 §4.4, §4.12).

use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::Arc;

use andromeda_core::Principal;
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::serve::IncomingStream;
use serde_json::json;
use tokio::net::UnixListener;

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

/// Who is calling, attached to every request that passed identification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    pub principal: Principal,
    pub uid: Option<u32>,
    pub listener: ListenerKind,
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
    let listener = UnixListener::from_std(listener)?;
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<UdsPeer>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
