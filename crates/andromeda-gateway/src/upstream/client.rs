//! Upstream connections (T05 §4.6.6): TCP to a filtered address, TLS with
//! the registry's host name as SNI, HTTP/1.1, and a small idle pool (at most
//! 4 per provider origin, dropped after 90 s). No HTTP proxy is ever used.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::resolve::{NoAddress, Resolve, addresses};
use super::roots::Roots;
use crate::registry::url::{BaseUrl, Host, Scheme};
use crate::registry::{NetworkClass, Provider};

/// Idle connections kept per provider origin.
const IDLE_PER_ORIGIN: usize = 4;
/// How long an idle connection is kept.
const IDLE_FOR: Duration = Duration::from_secs(90);

/// Why a request did not reach the provider.
#[derive(Debug, PartialEq, Eq)]
pub enum ConnectError {
    /// `https` and no trust roots (`details.reason = "no_ca_roots"`).
    NoRoots,
    NoAddress(NoAddress),
    /// Connecting, the TLS handshake or the HTTP handshake failed or timed
    /// out on every address: nothing was sent.
    Unreachable(String),
    /// The exchange broke after the request may have been written (no
    /// response head came): the provider may have received, and billed, it.
    Broken(String),
}

type Origin = (Scheme, Host, u16, NetworkClass);
type Pool = Arc<Mutex<HashMap<Origin, Vec<(SendRequest<Full<Bytes>>, Instant)>>>>;

/// The pooled client.
pub struct Client {
    roots: Roots,
    resolver: Arc<dyn Resolve>,
    connect_timeout: Duration,
    idle: Pool,
}

impl Client {
    #[must_use]
    pub fn new(roots: Roots, resolver: Arc<dyn Resolve>, connect_timeout: Duration) -> Self {
        Self {
            roots,
            resolver,
            connect_timeout,
            idle: Arc::default(),
        }
    }

    #[must_use]
    pub fn roots(&self) -> &Roots {
        &self.roots
    }

    /// Sends `request` to `provider` and returns the response head (the body
    /// streams). A pooled connection that closed before the request was
    /// written is replaced once; a request that may have been written is
    /// never sent again.
    ///
    /// `written` becomes `true` once the request may have reached the
    /// provider, so a caller that stops waiting (this future dropped) knows
    /// whether it can have been billed: from the moment a connection, kept
    /// or new, is given it. Resolving, connecting and TLS come before.
    ///
    /// # Errors
    /// [`ConnectError`] when no connection could be made, or the request
    /// failed before any response.
    pub async fn send(
        &self,
        provider: &Provider,
        request: Request<Full<Bytes>>,
        written: &AtomicBool,
    ) -> Result<Response<Incoming>, ConnectError> {
        let base = &provider.base_url;
        let origin: Origin = (base.scheme, base.host.clone(), base.port, provider.network);
        let mut request = request;
        if let Some(mut sender) = self.take_idle(&origin) {
            written.store(true, Ordering::Release);
            match sender.try_send_request(request).await {
                Ok(response) => {
                    self.reuse_later(origin, sender);
                    return Ok(response);
                }
                Err(mut error) => match error.take_message() {
                    // Not written: the pooled connection had died.
                    Some(unsent) => {
                        written.store(false, Ordering::Release);
                        request = unsent;
                    }
                    None => return Err(ConnectError::Broken(error.into_error().to_string())),
                },
            }
        }
        let mut sender = self.connect(base, provider.network).await?;
        written.store(true, Ordering::Release);
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| ConnectError::Broken(error.to_string()))?;
        self.reuse_later(origin, sender);
        Ok(response)
    }

    fn take_idle(&self, origin: &Origin) -> Option<SendRequest<Full<Bytes>>> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let list = idle.get_mut(origin)?;
        while let Some((sender, since)) = list.pop() {
            if since.elapsed() < IDLE_FOR && sender.is_ready() {
                return Some(sender);
            }
        }
        None
    }

    /// Returns the connection to the pool once its response body is done
    /// (HTTP/1.1: the connection is ready again only then); a connection
    /// whose body is abandoned closes instead.
    fn reuse_later(&self, origin: Origin, mut sender: SendRequest<Full<Bytes>>) {
        let idle = Arc::clone(&self.idle);
        tokio::spawn(async move {
            if sender.ready().await.is_err() {
                return;
            }
            let mut idle = idle.lock().unwrap_or_else(PoisonError::into_inner);
            let list = idle.entry(origin).or_default();
            list.retain(|(sender, since)| since.elapsed() < IDLE_FOR && !sender.is_closed());
            if list.len() < IDLE_PER_ORIGIN {
                list.push((sender, Instant::now()));
            }
        });
    }

    /// A new connection, ready for a request. Each address has the connect
    /// timeout for TCP and TLS; resolving the name takes its time from the
    /// first one's.
    async fn connect(
        &self,
        base: &BaseUrl,
        network: NetworkClass,
    ) -> Result<SendRequest<Full<Bytes>>, ConnectError> {
        let tls = match base.scheme {
            Scheme::Https => Some(self.roots.tls.clone().ok_or(ConnectError::NoRoots)?),
            Scheme::Http => None,
        };
        let mut deadline = tokio::time::Instant::now() + self.connect_timeout;
        let resolving = addresses(self.resolver.as_ref(), base, network);
        let candidates = tokio::time::timeout_at(deadline, resolving)
            .await
            .unwrap_or_else(|_| Err(NoAddress::Unresolved("timed out".into())))
            .map_err(ConnectError::NoAddress)?;
        let mut last = String::from("no address");
        for address in candidates {
            let attempt = async {
                let tcp = TcpStream::connect(address)
                    .await
                    .map_err(|error| error.to_string())?;
                let _ = tcp.set_nodelay(true);
                match &tls {
                    None => handshake(TokioIo::new(tcp)).await,
                    Some(config) => {
                        let name = match &base.host {
                            Host::Name(name) => ServerName::try_from(name.clone())
                                .map_err(|error| error.to_string())?,
                            Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
                        };
                        let stream = TlsConnector::from(Arc::clone(config))
                            .connect(name, tcp)
                            .await
                            .map_err(|error| format!("TLS: {error}"))?;
                        handshake(TokioIo::new(stream)).await
                    }
                }
            };
            match tokio::time::timeout_at(deadline, attempt).await {
                Ok(Ok(sender)) => return Ok(sender),
                Ok(Err(error)) => last = format!("{address}: {error}"),
                Err(_) => last = format!("{address}: timed out"),
            }
            deadline = tokio::time::Instant::now() + self.connect_timeout;
        }
        Err(ConnectError::Unreachable(last))
    }
}

async fn handshake<T>(io: T) -> Result<SendRequest<Full<Bytes>>, String>
where
    T: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (sender, connection) = http1::handshake(io)
        .await
        .map_err(|error| error.to_string())?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}
