//! `SandboxBackend` (T06 §4.13): where `ExecService` gets processes from.
//! On Linux that is the privileged helper; without one, `NoneBackend`.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use thiserror::Error;
use tokio::sync::broadcast;

use crate::proto::{
    Account, AptRequest, ErrorMessage, HelperCapabilities, KillAllOk, LiveSpawn, SpawnId,
    SpawnRequest,
};
use crate::spawner::{ClientError, ControlEvent, ProcessConnection, SpawnerClient};

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("no sandbox backend is available")]
    Unavailable,
    #[error("the helper rejected the request: {} {}", .0.code, .0.message)]
    Rejected(ErrorMessage),
    #[error("new spawns are frozen")]
    Blocked,
    #[error("the helper connection was lost")]
    Lost,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl From<ClientError> for BackendError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::Rejected(e) if e.code == crate::proto::ErrorCode::Blocked => Self::Blocked,
            ClientError::Rejected(e) => Self::Rejected(e),
            ClientError::Io(e) => Self::Io(e),
            _ => Self::Lost,
        }
    }
}

/// A source of sandboxed processes.
pub trait SandboxBackend: Send + Sync + 'static {
    /// `linux-landlock`, `linux-uid` or `none`.
    fn name(&self) -> String;
    /// The latest handshake report; `None` without a helper.
    fn capabilities(&self) -> Option<HelperCapabilities>;
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>>;
    /// The root apt channel (T06 §4.4.3). Backends without one refuse.
    fn apt(&self, request: AptRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        let _ = request;
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn attach(&self, id: SpawnId) -> BoxFut<'_, Result<ProcessConnection, BackendError>>;
    fn list(&self) -> BoxFut<'_, Result<Vec<LiveSpawn>, BackendError>>;
    fn kill_all(
        &self,
        accounts: Vec<Account>,
        block_new: bool,
    ) -> BoxFut<'_, Result<KillAllOk, BackendError>>;
    fn unblock(&self, accounts: Vec<Account>) -> BoxFut<'_, Result<(), BackendError>>;
    fn subscribe(&self) -> broadcast::Receiver<ControlEvent>;
}

/// No helper: nothing can be spawned (T06 §4.14).
pub struct NoneBackend {
    events: broadcast::Sender<ControlEvent>,
}

impl Default for NoneBackend {
    fn default() -> Self {
        Self {
            events: broadcast::channel(1).0,
        }
    }
}

impl SandboxBackend for NoneBackend {
    fn name(&self) -> String {
        "none".to_owned()
    }
    fn capabilities(&self) -> Option<HelperCapabilities> {
        None
    }
    fn spawn(&self, _: SpawnRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn attach(&self, _: SpawnId) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn list(&self) -> BoxFut<'_, Result<Vec<LiveSpawn>, BackendError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn kill_all(&self, _: Vec<Account>, _: bool) -> BoxFut<'_, Result<KillAllOk, BackendError>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn unblock(&self, _: Vec<Account>) -> BoxFut<'_, Result<(), BackendError>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }
    fn subscribe(&self) -> broadcast::Receiver<ControlEvent> {
        self.events.subscribe()
    }
}

/// The privileged helper over `spawner.sock`. Pushed capability changes
/// replace the cached report.
pub struct HelperBackend {
    client: Arc<SpawnerClient>,
    capabilities: Arc<Mutex<HelperCapabilities>>,
    /// Cleared when the control connection is lost: from then on there is
    /// no sandbox (`sandbox_unavailable`) until T04 connects a new client
    /// and hands it over with `ExecService::replace_backend`.
    connected: Arc<std::sync::atomic::AtomicBool>,
}

impl HelperBackend {
    /// Wrap a connected client.
    ///
    /// # Errors
    /// [`BackendError::Unavailable`] when the handshake carried no report.
    pub fn new(client: SpawnerClient) -> Result<Self, BackendError> {
        let report = client
            .hello()
            .capabilities
            .clone()
            .ok_or(BackendError::Unavailable)?;
        let capabilities = Arc::new(Mutex::new(*report));
        let connected = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut events = client.subscribe();
        let cache = Arc::clone(&capabilities);
        let alive = Arc::clone(&connected);
        tokio::spawn(async move {
            loop {
                match events.recv().await {
                    Ok(ControlEvent::CapabilitiesChanged(report)) => {
                        *cache.lock().unwrap_or_else(PoisonError::into_inner) = *report;
                    }
                    Ok(ControlEvent::Disconnected) | Err(broadcast::error::RecvError::Closed) => {
                        alive.store(false, std::sync::atomic::Ordering::SeqCst);
                        return;
                    }
                    // Missed pushes: the newest report arrives with the next
                    // change; keep listening.
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                }
            }
        });
        Ok(Self {
            client: Arc::new(client),
            capabilities,
            connected,
        })
    }
}

impl SandboxBackend for HelperBackend {
    fn name(&self) -> String {
        self.capabilities
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .backend
            .clone()
    }
    fn capabilities(&self) -> Option<HelperCapabilities> {
        self.connected
            .load(std::sync::atomic::Ordering::SeqCst)
            .then(|| {
                self.capabilities
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            })
    }
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async move { Ok(self.client.spawn(request).await?) })
    }
    fn attach(&self, id: SpawnId) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async move { Ok(self.client.attach(id).await?) })
    }
    fn apt(&self, request: AptRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async move { Ok(self.client.apt(request).await?) })
    }
    fn list(&self) -> BoxFut<'_, Result<Vec<LiveSpawn>, BackendError>> {
        Box::pin(async move { Ok(self.client.list().await?) })
    }
    fn kill_all(
        &self,
        accounts: Vec<Account>,
        block_new: bool,
    ) -> BoxFut<'_, Result<KillAllOk, BackendError>> {
        Box::pin(async move { Ok(self.client.kill_all(&accounts, block_new).await?) })
    }
    fn unblock(&self, accounts: Vec<Account>) -> BoxFut<'_, Result<(), BackendError>> {
        Box::pin(async move { Ok(self.client.unblock(&accounts).await?) })
    }
    fn subscribe(&self) -> broadcast::Receiver<ControlEvent> {
        self.client.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::proto::{CapabilitiesUpdate, Direction, HelperMessage};
    use crate::spawner::codec::{read_frame, write_frame};

    /// The #146 review's note: a `capabilities_changed` the helper pushes
    /// right after `hello_ok`, before the backend subscribes, must reach the
    /// backend's cache instead of being dropped.
    #[tokio::test]
    async fn a_push_right_after_the_handshake_is_not_lost() {
        let dir = std::env::temp_dir().join(format!("andromeda-push-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let text = include_str!("../../tests/golden/hello_ok.json");
        let HelperMessage::HelloOk(hello) = HelperMessage::decode(text).unwrap() else {
            panic!("golden is not hello_ok");
        };
        let mut changed = *hello.capabilities.clone().unwrap();
        changed.seccomp.available = !changed.seccomp.available;
        let pushed = changed.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_frame(&mut stream, Direction::ToHelper).await.unwrap();
            let frames = [
                HelperMessage::HelloOk(hello),
                HelperMessage::CapabilitiesChanged(CapabilitiesUpdate {
                    capabilities: Box::new(pushed),
                }),
            ];
            for message in frames {
                let frame = message.to_frame().unwrap();
                write_frame(&mut stream, &frame, Direction::ToClient)
                    .await
                    .unwrap();
            }
            // Keep the connection open until the test is done.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let client = SpawnerClient::connect(&socket, "test").await.unwrap();
        // The push is dispatched before anyone subscribes.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let backend = HelperBackend::new(client).unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while backend.capabilities().as_ref() != Some(&changed) {
            assert!(tokio::time::Instant::now() < deadline, "the push was lost");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        server.abort();
        let _ = std::fs::remove_dir_all(dir);
    }
}
