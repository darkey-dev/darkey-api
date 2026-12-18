//! Darkey API: HTTPS server (TLS 1.3, rustls). Runs locally or on a VPS.

use axum::{Router, routing::get};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    let app = Router::new().route("/v1/health", get(|| async { "ok" }));
    // TLS 1.3 + X25519MLKEM768 and certificate handling land in step 2; plain HTTP is dev-only.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:7700").await.unwrap();
    tracing::info!("darkey-api (dev) listening on 127.0.0.1:7700");
    axum::serve(listener, app).await.unwrap();
}
