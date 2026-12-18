//! Configuration (environment variables):
//! - `DARKEY_ADDR`      listen address, default `127.0.0.1:7700`
//! - `DARKEY_DATA_DIR`  SQLite database and generated certificate, default `./darkey-data`
//! - `DARKEY_DATABASE_URL`  `postgres://…` (VPS mode) or `sqlite:…`; overrides the SQLite file
//!   in the data directory
//! - `DARKEY_TLS_CERT` / `DARKEY_TLS_KEY`  PEM files; when unset, a self-signed localhost
//!   certificate is generated in the data directory and its fingerprint is logged for pinning.

use std::net::SocketAddr;
use std::path::PathBuf;

use axum_server::tls_rustls::RustlsConfig;
use darkey_api::{AppState, connect_db, open_db, router, tls};
use darkey_core::KdfParams;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let addr: SocketAddr = std::env::var("DARKEY_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:7700".into())
        .parse()?;
    let data_dir = PathBuf::from(std::env::var("DARKEY_DATA_DIR").unwrap_or("darkey-data".into()));
    std::fs::create_dir_all(&data_dir)?;

    let (cert, key, generate) = match (
        std::env::var_os("DARKEY_TLS_CERT"),
        std::env::var_os("DARKEY_TLS_KEY"),
    ) {
        (Some(c), Some(k)) => (PathBuf::from(c), PathBuf::from(k), false),
        (None, None) => (data_dir.join("cert.pem"), data_dir.join("key.pem"), true),
        _ => return Err("set both DARKEY_TLS_CERT and DARKEY_TLS_KEY, or neither".into()),
    };
    let tls = tls::load_or_generate(&cert, &key, generate)?;

    let db = match std::env::var("DARKEY_DATABASE_URL") {
        Ok(url) if !url.is_empty() => connect_db(&url).await?,
        _ => open_db(&data_dir.join("darkey.db")).await?,
    };
    let app = router(AppState::new(db, KdfParams::RECOMMENDED));

    tracing::info!(%addr, fingerprint = %tls.fingerprint, "darkey-api listening (TLS 1.3 only)");
    axum_server::bind_rustls(addr, RustlsConfig::from_config(tls.config))
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}
