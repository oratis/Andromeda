//! Trust roots for upstream TLS (T05 §4.6.6).
//!
//! The roots are read once at startup from the deployment's `ca_bundle`, or
//! else from the platform's PEM bundle. T05 §4.6.6 names
//! `rustls-native-certs`; on Linux and FreeBSD that crate reads the same
//! files, so they are read here directly, without adding the crate and its
//! platform dependencies. With no roots the gateway still starts and
//! answers every TLS provider 502 `no_ca_roots` (`doctor` reports it).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::{ClientConfig, RootCertStore};

/// Platform bundles, in the order they are tried (Debian/Ubuntu, Fedora/RHEL,
/// Alpine and macOS, FreeBSD).
pub const SYSTEM_BUNDLES: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/usr/local/share/certs/ca-root-nss.crt",
];

/// The roots the gateway trusts, and where they came from.
#[derive(Clone)]
pub struct Roots {
    /// `None` when no root could be loaded.
    pub tls: Option<Arc<ClientConfig>>,
    pub source: Option<PathBuf>,
    pub count: usize,
    /// Why nothing was loaded, for `doctor`.
    pub problem: Option<String>,
}

impl std::fmt::Debug for Roots {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Roots")
            .field("source", &self.source)
            .field("count", &self.count)
            .field("problem", &self.problem)
            .finish_non_exhaustive()
    }
}

impl Roots {
    /// `ca_bundle` when configured (only that file, no fallback), else the
    /// first platform bundle that yields at least one certificate.
    #[must_use]
    pub fn load(ca_bundle: Option<&Path>) -> Self {
        let candidates: Vec<PathBuf> = match ca_bundle {
            Some(path) => vec![path.to_path_buf()],
            None => SYSTEM_BUNDLES.iter().map(PathBuf::from).collect(),
        };
        let mut problems = Vec::new();
        for path in candidates {
            match read_bundle(&path) {
                Ok(certificates) if !certificates.is_empty() => {
                    let mut store = RootCertStore::empty();
                    let (count, _) = store.add_parsable_certificates(certificates);
                    if count > 0 {
                        return Self {
                            tls: Some(client_config(store)),
                            source: Some(path),
                            count,
                            problem: None,
                        };
                    }
                    problems.push(format!("{}: no usable certificate", path.display()));
                }
                Ok(_) => problems.push(format!("{}: no certificate", path.display())),
                Err(error) => problems.push(format!("{}: {error}", path.display())),
            }
        }
        Self {
            tls: None,
            source: None,
            count: 0,
            problem: Some(problems.join("; ")),
        }
    }
}

fn read_bundle(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|error| error.to_string())?;
    iter.collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())
}

/// TLS 1.2 and 1.3 over `ring`, verification always on, ALPN `http/1.1`.
///
/// The provider is named explicitly rather than taken from the process
/// default, so another crate's features can never switch it. rustls
/// 0.23.48 deprecates `ring::default_provider` because ring has no
/// post-quantum key exchange; aws-lc-rs, which has one, is excluded on
/// purpose (it needs a C toolchain and cmake, T05 §10).
#[allow(deprecated)]
fn client_config(roots: RootCertStore) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}
