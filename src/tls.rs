//! TLS 1.3 only, with the hybrid post-quantum X25519MLKEM768 key exchange preferred
//! (rustls' aws-lc-rs default), falling back to X25519.

use std::path::Path;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

pub struct Tls {
    pub config: Arc<ServerConfig>,
    /// SHA-256 of the leaf certificate, for clients that pin it (local mode).
    pub fingerprint: String,
}

/// Loads `cert.pem` / `key.pem` from the given paths, or creates a self-signed pair for
/// localhost in `data_dir` on first run.
pub fn load_or_generate(
    cert_path: &Path,
    key_path: &Path,
    generate_if_missing: bool,
) -> std::io::Result<Tls> {
    if generate_if_missing && !cert_path.exists() && !key_path.exists() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .map_err(std::io::Error::other)?;
        std::fs::write(cert_path, ck.cert.pem())?;
        write_private(key_path, ck.signing_key.serialize_pem().as_bytes())?;
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(std::io::Error::other)?
        .collect::<Result<_, _>>()
        .map_err(std::io::Error::other)?;
    let key = PrivateKeyDer::from_pem_file(key_path).map_err(std::io::Error::other)?;
    let fingerprint = certs
        .first()
        .map(|c| hex(&Sha256::digest(c.as_ref())))
        .unwrap_or_default();

    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(std::io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(std::io::Error::other)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Tls {
        config: Arc::new(config),
        fingerprint,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(data)
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, data)
}
