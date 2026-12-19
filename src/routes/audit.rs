use axum::Json;
use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};

use crate::auth::Owner;
use crate::error::ApiResult;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct AuditQuery {
    #[serde(default = "default_limit")]
    limit: i64,
    before_id: Option<i64>,
}

fn default_limit() -> i64 {
    100
}

#[derive(Serialize)]
pub struct AuditEntry {
    id: i64,
    at: i64,
    actor: String,
    action: String,
    project_id: Option<String>,
    secret_name: Option<String>,
    allowed: bool,
    /// Extra context, such as `ttl_secs=86400` on `access.approve`.
    detail: Option<String>,
}

type AuditRow = (
    i64,
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    i64,
    Option<String>,
);

pub async fn list(
    _: Owner,
    State(state): State<AppState>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Vec<AuditEntry>>> {
    // `allowed` is BOOLEAN on Postgres and INTEGER on SQLite; the CASE yields an integer on both.
    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT id, at, actor, action, project_id, secret_name,
                CASE WHEN allowed THEN 1 ELSE 0 END AS allowed, detail
         FROM audit WHERE id < $1 ORDER BY id DESC LIMIT $2",
    )
    .bind(q.before_id.unwrap_or(i64::MAX))
    .bind(q.limit.clamp(1, 1000))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, at, actor, action, project_id, secret_name, allowed, detail)| AuditEntry {
                    id,
                    at,
                    actor,
                    action,
                    project_id,
                    secret_name,
                    allowed: allowed != 0,
                    detail,
                },
            )
            .collect(),
    ))
}
