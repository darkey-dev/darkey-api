//! Darkey API: stores secrets encrypted with `darkey-core` and serves them over HTTPS only.

pub mod auth;
pub mod error;
pub mod routes;
pub mod state;
pub mod tls;
pub mod util;

use std::path::Path;
use std::str::FromStr;

use axum::Router;
use axum::routing::{delete, get, post, put};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

pub use state::AppState;

pub fn router(state: AppState) -> Router {
    use routes::{agents, audit, projects, vault};
    Router::new()
        .route("/v1/health", get(|| async { "ok" }))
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
                .put(projects::put_secret)
                .delete(projects::delete_secret),
        )
        .route("/v1/agents", get(agents::list).post(agents::create))
        .route("/v1/agents/{id}", delete(agents::revoke))
        .route("/v1/agent/resolve", post(agents::resolve))
        .route("/v1/audit", get(audit::list))
        .with_state(state)
}

pub async fn open_db(path: &Path) -> Result<SqlitePool, sqlx::Error> {
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new().connect_with(opts).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}
