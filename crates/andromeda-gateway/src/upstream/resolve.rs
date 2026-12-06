//! Upstream addresses (T05 §4.6.6): the host and port come only from the
//! registry; names are resolved, and every address is filtered by the
//! provider's network class before it is used, so a DNS answer cannot
//! point a provider at an internal address (DNS rebinding included: the
//! filtered addresses are the ones connected to).

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;

use crate::registry::NetworkClass;
use crate::registry::addr::{LOCAL_CONTROL_PORTS, is_local_allowed, is_public_unicast};
use crate::registry::url::{BaseUrl, Host};

/// Name resolution. The system resolver in production; tests map the mock's
/// host names to it. Either way the result goes through [`allowed`].
pub trait Resolve: Send + Sync + 'static {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + '_>>;
}

/// `getaddrinfo` through tokio.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + '_>> {
        let host = host.to_owned();
        Box::pin(async move { Ok(tokio::net::lookup_host((host, port)).await?.collect()) })
    }
}

/// Whether a provider of class `network` may connect to `address`.
#[must_use]
pub fn allowed(network: NetworkClass, address: SocketAddr) -> bool {
    match network {
        NetworkClass::Public => is_public_unicast(address.ip()),
        NetworkClass::Local => {
            is_local_allowed(address.ip()) && !LOCAL_CONTROL_PORTS.contains(&address.port())
        }
    }
}

/// Why no address is usable.
#[derive(Debug, PartialEq, Eq)]
pub enum NoAddress {
    /// The name did not resolve.
    Unresolved(String),
    /// Every address was refused by the class filter.
    Refused(Vec<SocketAddr>),
}

/// The addresses of `base` that its class allows, in resolver order.
///
/// # Errors
/// [`NoAddress`] when nothing is left.
pub async fn addresses(
    resolver: &dyn Resolve,
    base: &BaseUrl,
    network: NetworkClass,
) -> Result<Vec<SocketAddr>, NoAddress> {
    let all = match &base.host {
        Host::Ip(ip) => vec![SocketAddr::new(*ip, base.port)],
        Host::Name(name) => resolver
            .resolve(name, base.port)
            .await
            .map_err(|error| NoAddress::Unresolved(error.to_string()))?,
    };
    let (kept, refused): (Vec<_>, Vec<_>) = all
        .into_iter()
        .partition(|address| allowed(network, *address));
    if kept.is_empty() {
        return Err(NoAddress::Refused(refused));
    }
    Ok(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Vec<SocketAddr>);

    impl Resolve for Fixed {
        fn resolve(
            &self,
            _: &str,
            _: u16,
        ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + '_>> {
            let answer = self.0.clone();
            Box::pin(async move { Ok(answer) })
        }
    }

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// Adversarial (T05 §4.6.6): a public provider's name resolving to an
    /// internal address is refused; a mixed answer keeps only the public
    /// ones (DNS rebinding); a local provider never reaches metadata
    /// addresses or the local control ports.
    #[tokio::test]
    async fn addresses_are_filtered_by_class() {
        let public = BaseUrl::parse("https://api.example.com").unwrap();
        for internal in [
            "127.0.0.1:443",
            "10.1.2.3:443",
            "169.254.169.254:443",
            "[::1]:443",
            "[::ffff:192.168.1.1]:443",
            "100.64.0.1:443",
            "[fd00::1]:443",
        ] {
            let resolver = Fixed(vec![at(internal)]);
            assert!(
                matches!(
                    addresses(&resolver, &public, NetworkClass::Public).await,
                    Err(NoAddress::Refused(_))
                ),
                "{internal}"
            );
        }
        let mixed = Fixed(vec![at("10.0.0.5:443"), at("93.184.216.34:443")]);
        assert_eq!(
            addresses(&mixed, &public, NetworkClass::Public)
                .await
                .unwrap(),
            [at("93.184.216.34:443")]
        );
        let local = BaseUrl::parse("http://ollama.lan:11434").unwrap();
        let answers = Fixed(vec![
            at("169.254.169.254:11434"),
            at("8.8.8.8:11434"),
            at("192.168.1.20:11434"),
        ]);
        assert_eq!(
            addresses(&answers, &local, NetworkClass::Local)
                .await
                .unwrap(),
            [at("192.168.1.20:11434")]
        );
        for port in LOCAL_CONTROL_PORTS {
            assert!(!allowed(
                NetworkClass::Local,
                SocketAddr::new([127, 0, 0, 1].into(), port)
            ));
        }
        let literal = BaseUrl::parse("https://10.0.0.1").unwrap();
        assert!(
            addresses(&Fixed(vec![]), &literal, NetworkClass::Public)
                .await
                .is_err()
        );
    }
}
