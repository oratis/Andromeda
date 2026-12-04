//! `SandboxBackend` (T06 §4.13): where `ExecService` gets processes from.
//! On Linux that is the privileged helper; without one, `NoneBackend`.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use thiserror::Error;
use tokio::sync::broadcast;

use crate::proto::{
    Account, ErrorMessage, HelperCapabilities, KillAllOk, LiveSpawn, SpawnId, SpawnRequest,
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
        let mut events = client.subscribe();
        let cache = Arc::clone(&capabilities);
        tokio::spawn(async move {
            while let Ok(event) = events.recv().await {
                if let ControlEvent::CapabilitiesChanged(report) = event {
                    *cache.lock().unwrap_or_else(PoisonError::into_inner) = *report;
                }
            }
        });
        Ok(Self {
            client: Arc::new(client),
            capabilities,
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
        Some(
            self.capabilities
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async move { Ok(self.client.spawn(request).await?) })
    }
    fn attach(&self, id: SpawnId) -> BoxFut<'_, Result<ProcessConnection, BackendError>> {
        Box::pin(async move { Ok(self.client.attach(id).await?) })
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
