//! Darkey API: stores secrets encrypted with `darkey-core` and serves them over HTTPS only.

pub mod auth;
pub mod db;
pub mod error;
pub mod ratelimit;
pub mod routes;
pub mod state;
pub mod tls;
pub mod util;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::handler::Handler;
use axum::http::header;
use axum::routing::{delete, get, post, put};

pub use db::{Db, connect_db, open_db};
pub use state::AppState;

/// The OpenAPI 3.1 description of this API, also served at `GET /v1/openapi.yaml`.
pub const OPENAPI_YAML: &str = include_str!("../openapi.yaml");

pub fn router(state: AppState) -> Router {
    use routes::{access, agents, audit, projects, vault};
    Router::new()
        .route("/v1/health", get(|| async { "ok" }))
        .route(
            "/v1/openapi.yaml",
            get(|| async { ([(header::CONTENT_TYPE, "application/yaml")], OPENAPI_YAML) }),
        )
        .route("/v1/vault", get(vault::status))
        .route("/v1/vault/init", post(vault::init))
        .route("/v1/vault/unlock", post(vault::unlock))
        .route("/v1/vault/lock", post(vault::lock))
        .route("/v1/vault/password", put(vault::change_password))
        .route("/v1/projects", get(projects::list).post(projects::create))
        .route("/v1/projects/{id}", delete(projects::delete))
        .route("/v1/projects/{id}/rotate", post(projects::rotate))
        .route("/v1/projects/{id}/secrets", get(projects::list_secrets))
        .route(
            "/v1/projects/{id}/secrets/{name}",
            get(projects::get_secret)
                // Room for a base64 file larger than the 1 MiB limit, so that it gets a clear 400.
                .put(projects::put_secret.layer(DefaultBodyLimit::max(4 * 1024 * 1024)))
                .delete(projects::delete_secret),
        )
        .route("/v1/agents", get(agents::list).post(agents::create))
        .route("/v1/agents/{id}", delete(agents::revoke))
        .route("/v1/agent/resolve", post(agents::resolve))
        .route("/v1/agent/me", get(agents::me))
        .route("/v1/agent/catalog", get(agents::catalog))
        .route("/v1/agent/access-requests", post(access::create))
        .route("/v1/agent/access-requests/{id}", get(access::get_for_agent))
        .route("/v1/access-requests", get(access::list))
        .route("/v1/access-requests/{id}/approve", post(access::approve))
        .route("/v1/access-requests/{id}/deny", post(access::deny))
        .route("/v1/audit", get(audit::list))
        .with_state(state)
}
