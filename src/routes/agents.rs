use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use darkey_core::Sealed;
use serde::{Deserialize, Serialize};

use crate::auth::{AGENT_PREFIX, Agent, Owner, hash_hex, new_token};
use crate::error::{ApiError, ApiResult};
use crate::routes::projects::project_key;
use crate::state::AppState;
use crate::util::{audit, now};

#[derive(Deserialize)]
pub struct CreateAgent {
    name: String,
    projects: Vec<String>,
    /// Seconds from now. `None` means no expiry.
    ttl_secs: Option<i64>,
}

#[derive(Serialize)]
pub struct CreatedAgent {
    id: String,
    /// Shown once. Only its hash is stored.
    token: String,
    expires_at: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct AgentRow {
    id: String,
    name: String,
    created_at: i64,
    expires_at: Option<i64>,
    revoked_at: Option<i64>,
}

#[derive(Serialize)]
pub struct AgentInfo {
    id: String,
    name: String,
    projects: Vec<String>,
    created_at: i64,
    expires_at: Option<i64>,
    revoked_at: Option<i64>,
}

#[derive(Deserialize)]
pub struct ResolveRequest {
    project: String,
    /// Restrict to these names. Empty means every secret of the project.
    #[serde(default)]
    names: Vec<String>,
}

#[derive(Serialize)]
pub struct ResolveResponse {
    secrets: BTreeMap<String, String>,
}

pub async fn create(
    _: Owner,
    State(state): State<AppState>,
    Json(req): Json<CreateAgent>,
) -> ApiResult<Json<CreatedAgent>> {
    if req.name.trim().is_empty() {
        return Err(ApiError::BadRequest("name is required".into()));
    }
    if req.projects.is_empty() {
        return Err(ApiError::BadRequest(
            "an agent needs at least one project".into(),
        ));
    }
    if req.ttl_secs.is_some_and(|t| t <= 0) {
        return Err(ApiError::BadRequest("ttl_secs must be positive".into()));
    }
    let id = uuid::Uuid::new_v4().to_string();
    let token = new_token(AGENT_PREFIX)?;
    let created_at = now();
    let expires_at = req.ttl_secs.map(|t| created_at + t);

    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO agents (id, name, token_hash, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(req.name.trim())
    .bind(hash_hex(&token))
    .bind(created_at)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    for project in &req.projects {
        let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM projects WHERE id = $1")
            .bind(project)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            return Err(ApiError::BadRequest(format!("unknown project {project}")));
        }
        sqlx::query("INSERT INTO agent_projects (agent_id, project_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(&id)
            .bind(project)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    audit(&state.db, "owner", "agent.create", None, None, true).await?;
    Ok(Json(CreatedAgent {
        id,
        token,
        expires_at,
    }))
}

pub async fn list(_: Owner, State(state): State<AppState>) -> ApiResult<Json<Vec<AgentInfo>>> {
    let rows: Vec<AgentRow> = sqlx::query_as(
        "SELECT id, name, created_at, expires_at, revoked_at FROM agents ORDER BY created_at",
    )
    .fetch_all(&state.db)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for AgentRow {
        id,
        name,
        created_at,
        expires_at,
        revoked_at,
    } in rows
    {
        let projects: Vec<(String,)> =
            sqlx::query_as("SELECT project_id FROM agent_projects WHERE agent_id = $1")
                .bind(&id)
                .fetch_all(&state.db)
                .await?;
        out.push(AgentInfo {
            id,
            name,
            projects: projects.into_iter().map(|(p,)| p).collect(),
            created_at,
            expires_at,
            revoked_at,
        });
    }
    Ok(Json(out))
}

pub async fn revoke(
    _: Owner,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<()> {
    let done =
        sqlx::query("UPDATE agents SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL")
            .bind(now())
            .bind(&id)
            .execute(&state.db)
            .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    audit(&state.db, "owner", "agent.revoke", None, None, true).await?;
    Ok(())
}

/// Used by the Darkey CLI (`darkey run`, the proxy, MCP) on the agent's behalf, so it can inject
/// values into a child process or an outgoing request. The agent process itself should never
/// hold the agent token.
pub async fn resolve(
    agent: Agent,
    State(state): State<AppState>,
    Json(req): Json<ResolveRequest>,
) -> ApiResult<Json<ResolveResponse>> {
    let actor = format!("agent:{}", agent.id);
    if !agent.projects.contains(&req.project) {
        audit(
            &state.db,
            &actor,
            "secret.resolve",
            Some(&req.project),
            None,
            false,
        )
        .await?;
        return Err(ApiError::Forbidden);
    }
    let key = project_key(&state, &req.project).await?;
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT name, sealed FROM secrets WHERE project_id = $1")
            .bind(&req.project)
            .fetch_all(&state.db)
            .await?;
    let mut secrets = BTreeMap::new();
    for (name, sealed) in rows {
        if !req.names.is_empty() && !req.names.contains(&name) {
            continue;
        }
        let sealed: Sealed = serde_json::from_str(&sealed)?;
        let value = key.decrypt_secret(&name, &sealed)?;
        audit(
            &state.db,
            &actor,
            "secret.resolve",
            Some(&req.project),
            Some(&name),
            true,
        )
        .await?;
        secrets.insert(name, value.as_str().to_owned());
    }
    Ok(Json(ResolveResponse { secrets }))
}
