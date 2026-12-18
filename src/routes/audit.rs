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

#[derive(Serialize, sqlx::FromRow)]
pub struct AuditEntry {
    id: i64,
    at: i64,
    actor: String,
    action: String,
    project_id: Option<String>,
    secret_name: Option<String>,
    allowed: bool,
}

pub async fn list(
    _: Owner,
    State(state): State<AppState>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Vec<AuditEntry>>> {
    let rows: Vec<AuditEntry> = sqlx::query_as(
        "SELECT id, at, actor, action, project_id, secret_name, allowed FROM audit
         WHERE id < ? ORDER BY id DESC LIMIT ?",
    )
    .bind(q.before_id.unwrap_or(i64::MAX))
    .bind(q.limit.clamp(1, 1000))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}
