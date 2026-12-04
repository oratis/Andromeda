//! A throwaway test CA and a server certificate for every provider host
//! (T17 §4.3). Generated at start-up and never persisted except the CA
//! certificate, which the derived test image trusts. The CA carries name
//! constraints for those hosts, so even a leaked CA key could not vouch
//! for any other name.

use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, GeneralSubtree, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, NameConstraints,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// The CA certificate (PEM) and a server configuration for its names.
pub struct TestPki {
    pub ca_pem: String,
    pub ca_der: CertificateDer<'static>,
    pub server: Arc<ServerConfig>,
    issuer: Issuer<'static, KeyPair>,
}

fn err(e: &dyn std::fmt::Display) -> String {
    e.to_string()
}

/// Generate a CA constrained to `names` and a leaf certificate covering
/// them.
///
/// # Errors
/// Key generation, signing or the TLS configuration failed.
pub fn generate(names: &[&str]) -> Result<TestPki, String> {
    let ca_key = KeyPair::generate().map_err(|e| err(&e))?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).map_err(|e| err(&e))?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Andromeda mock upstream test CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.name_constraints = Some(NameConstraints {
        permitted_subtrees: names
            .iter()
            .map(|n| GeneralSubtree::DnsName((*n).to_owned()))
            .collect(),
        excluded_subtrees: Vec::new(),
    });
    let ca_cert = ca_params.self_signed(&ca_key).map_err(|e| err(&e))?;
    let ca_der = CertificateDer::from(ca_cert.der().to_vec());
    let issuer = Issuer::new(ca_params, ca_key);
    let server = leaf_config(&issuer, &ca_der, names)?;
    Ok(TestPki {
        ca_pem: ca_cert.pem(),
        ca_der,
        server,
        issuer,
    })
}

impl TestPki {
    /// A server configuration with a fresh leaf certificate for `names`,
    /// signed by this CA, offering HTTP/1.1 only.
    ///
    /// # Errors
    /// Key generation, signing or the TLS configuration failed.
    pub fn server_config(&self, names: &[&str]) -> Result<Arc<ServerConfig>, String> {
        leaf_config(&self.issuer, &self.ca_der, names)
    }
}

fn leaf_config(
    issuer: &Issuer<'static, KeyPair>,
    ca_der: &CertificateDer<'static>,
    names: &[&str],
) -> Result<Arc<ServerConfig>, String> {
    let leaf_key = KeyPair::generate().map_err(|e| err(&e))?;
    let mut leaf_params =
        CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
            .map_err(|e| err(&e))?;
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "andromeda-mock-upstream");
    let leaf = leaf_params
        .signed_by(&leaf_key, issuer)
        .map_err(|e| err(&e))?;
    let chain = vec![leaf.der().clone(), ca_der.clone()];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    // Only the `ring` provider is compiled in, so the default is ring.
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| err(&e))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
