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
use axum::http::header;
use axum::routing::{delete, get, post, put};

pub use db::{Db, connect_db, open_db};
pub use state::AppState;

/// The OpenAPI 3.1 description of this API, also served at `GET /v1/openapi.yaml`.
pub const OPENAPI_YAML: &str = include_str!("../openapi.yaml");

pub fn router(state: AppState) -> Router {
    use routes::{agents, audit, projects, vault};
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
        .route("/v1/vault/owner", get(vault::owner).put(vault::set_owner))
        .route("/v1/projects", get(projects::list).post(projects::create))
        .route("/v1/projects/{id}", delete(projects::delete))
        .route("/v1/projects/{id}/rotate", post(projects::rotate))
        .route("/v1/projects/{id}/secrets", get(projects::list_secrets))
        .route(
            "/v1/projects/{id}/secrets/{name}",
            get(projects::get_secret)
                .put(projects::put_secret)
                .delete(projects::delete_secret),
        )
        .route("/v1/agents", get(agents::list).post(agents::create))
        .route("/v1/agents/{id}", delete(agents::revoke))
        .route("/v1/agent/resolve", post(agents::resolve))
        .route("/v1/audit", get(audit::list))
        .with_state(state)
}
