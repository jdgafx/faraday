use faraday_core::{FaradayError, Result};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Opt-in local Root CA paths under `<faraday_home>/ca/`.
#[derive(Debug, Clone)]
pub struct LocalCaPaths {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

impl LocalCaPaths {
    pub fn from_home(faraday_home: &Path) -> Self {
        let dir = faraday_home.join("ca");
        Self {
            cert_path: dir.join("ca.pem"),
            key_path: dir.join("ca-key.pem"),
        }
    }

    pub fn exists(&self) -> bool {
        self.cert_path.is_file() && self.key_path.is_file()
    }
}

fn build_ca_params() -> Result<CertificateParams> {
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| FaradayError::fail_closed(format!("rcgen params error: {e}")))?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "New Dawn AI - Faraday Local CA");
    dn.push(DnType::CommonName, "Faraday Local Inspection Root CA");
    params.distinguished_name = dn;
    Ok(params)
}

/// Generate a local Root CA (`faraday tls init --home <dir>`) enabling HTTPS `CONNECT`
/// request body DLP inspection. Key file is restricted to `0600`.
pub fn init_local_ca(faraday_home: &Path) -> Result<LocalCaPaths> {
    let paths = LocalCaPaths::from_home(faraday_home);
    if let Some(parent) = paths.cert_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| FaradayError::fail_closed(format!("failed to create CA dir: {e}")))?;
    }

    let params = build_ca_params()?;
    let key_pair = KeyPair::generate()
        .map_err(|e| FaradayError::fail_closed(format!("CA keygen error: {e}")))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| FaradayError::fail_closed(format!("CA self-sign error: {e}")))?;

    fs::write(&paths.cert_path, cert.pem())
        .map_err(|e| FaradayError::fail_closed(format!("failed to write ca.pem: {e}")))?;
    fs::write(&paths.key_path, key_pair.serialize_pem())
        .map_err(|e| FaradayError::fail_closed(format!("failed to write ca-key.pem: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&paths.key_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            FaradayError::fail_closed(format!("failed to chmod 0600 ca-key.pem: {e}"))
        })?;
    }
    Ok(paths)
}

/// Mint a per-host leaf TLS `ServerConfig` signed by the local Root CA for HTTPS MITM inspection.
pub fn mint_host_server_config(
    ca_paths: &LocalCaPaths,
    hostname: &str,
) -> Result<Arc<rustls::ServerConfig>> {
    if !ca_paths.cert_path.is_file() {
        return Err(FaradayError::fail_closed("CA cert file ca.pem missing"));
    }
    let ca_key_pem = fs::read_to_string(&ca_paths.key_path)
        .map_err(|e| FaradayError::fail_closed(format!("failed to read ca-key.pem: {e}")))?;
    let ca_key = KeyPair::from_pem(&ca_key_pem)
        .map_err(|e| FaradayError::fail_closed(format!("invalid CA key PEM: {e}")))?;
    let ca_cert = build_ca_params()?
        .self_signed(&ca_key)
        .map_err(|e| FaradayError::fail_closed(format!("failed to reconstruct CA cert: {e}")))?;

    let leaf_params = CertificateParams::new(vec![hostname.to_string()])
        .map_err(|e| FaradayError::fail_closed(format!("leaf cert params error: {e}")))?;
    let leaf_key = KeyPair::generate()
        .map_err(|e| FaradayError::fail_closed(format!("leaf keygen error: {e}")))?;
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .map_err(|e| FaradayError::fail_closed(format!("leaf sign error: {e}")))?;

    let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| FaradayError::fail_closed(format!("rustls protocol error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| FaradayError::fail_closed(format!("rustls server config error: {e}")))?;
    Ok(Arc::new(cfg))
}

/// Human-readable TLS inspection status string for `faraday status`.
pub fn tls_inspection_status(faraday_home: &Path) -> String {
    let ca = LocalCaPaths::from_home(faraday_home);
    if ca.exists() {
        format!("ACTIVE (Root CA: {})", ca.cert_path.display())
    } else {
        "HOSTNAME-ONLY (WARNING: HTTPS CONNECT bodies are uninspected; run `faraday tls init` for full DLP)".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_ca_and_mint_leaf_cert() {
        let home = tempfile::tempdir().unwrap();
        assert!(tls_inspection_status(home.path()).contains("HOSTNAME-ONLY"));

        let ca = init_local_ca(home.path()).unwrap();
        assert!(ca.exists());
        assert!(tls_inspection_status(home.path()).starts_with("ACTIVE"));

        let cfg = mint_host_server_config(&ca, "api.github.com").unwrap();
        assert!(Arc::strong_count(&cfg) == 1);
    }
}
