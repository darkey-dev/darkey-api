//! Access requests: an agent asks for a project it may not use (or no longer may), with a reason;
//! the owner approves or denies it, typically from the desktop app's popup.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use crate::auth::{Agent, Owner};
use crate::db::Db;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::util::{audit, now};

/// How long a request waits for the owner before it reads as `expired`.
pub const PENDING_TTL_SECS: i64 = 600;
pub const MAX_PENDING_PER_AGENT: i64 = 3;
const MAX_REASON_LEN: usize = 500;
const DEFAULT_GRANT_SECS: i64 = 3600;
const MIN_GRANT_SECS: i64 = 60;
const MAX_GRANT_SECS: i64 = 86_400;

#[derive(Deserialize)]
pub struct CreateRequest {
    /// Project id or name.
    project: String,
    reason: String,
    /// How long access lasts once approved.
    ttl_secs: Option<i64>,
}

#[derive(Serialize)]
pub struct Created {
    id: String,
    status: &'static str,
    expires_at: i64,
}

#[derive(Serialize)]
pub struct AgentView {
    id: String,
    status: String,
    project_id: String,
    /// When the access granted by an approval ends; `None` while not approved, or when the agent
    /// already had permanent access.
    granted_until: Option<i64>,
}

#[derive(Deserialize)]
pub struct ListQuery {
    status: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct OwnerView {
    id: String,
    agent_id: String,
    agent_name: String,
    project_id: String,
    project_name: String,
    reason: String,
    ttl_secs: i64,
    status: String,
    created_at: i64,
    expires_at: i64,
}

/// Pending requests past their deadline become `expired`. Run before any read or decision, so
/// no background task is needed.
async fn expire_stale(db: &Db) -> ApiResult<()> {
    sqlx::query("UPDATE access_requests SET status = 'expired' WHERE status = 'pending' AND expires_at <= $1")
        .bind(now())
        .execute(db)
        .await?;
    Ok(())
}

/// Trimmed, 1 to 500 characters, no control characters but newlines and tabs.
fn normalize_reason(raw: &str) -> ApiResult<String> {
    let reason = raw.trim();
    let len = reason.chars().count();
    if len == 0
        || len > MAX_REASON_LEN
        || reason
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(ApiError::BadRequest(format!(
            "reason must be 1 to {MAX_REASON_LEN} characters, without control characters other than newlines and tabs"
        )));
    }
    Ok(reason.to_owned())
}

pub async fn create(
    agent: Agent,
    State(state): State<AppState>,
    Json(req): Json<CreateRequest>,
) -> ApiResult<(StatusCode, Json<Created>)> {
    let reason = normalize_reason(&req.reason)?;
    let ttl_secs = req.ttl_secs.unwrap_or(DEFAULT_GRANT_SECS);
    if !(MIN_GRANT_SECS..=MAX_GRANT_SECS).contains(&ttl_secs) {
        return Err(ApiError::BadRequest(format!(
            "ttl_secs must be between {MIN_GRANT_SECS} and {MAX_GRANT_SECS}"
        )));
    }
    // An id wins over a name that happens to look like one.
    let project: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM projects WHERE id = $1 OR name = $1
         ORDER BY CASE WHEN id = $1 THEN 0 ELSE 1 END LIMIT 1",
    )
    .bind(&req.project)
    .fetch_optional(&state.db)
    .await?;
    let (project_id,) = project.ok_or(ApiError::NotFound)?;
    if agent.projects.contains(&project_id) {
        return Err(ApiError::Conflict(
            "the agent already has access to this project".into(),
        ));
    }

    expire_stale(&state.db).await?;
    let pending: Vec<(String, i64)> = sqlx::query_as(
        "SELECT project_id, expires_at FROM access_requests
         WHERE agent_id = $1 AND status = 'pending' ORDER BY expires_at",
    )
    .bind(&agent.id)
    .fetch_all(&state.db)
    .await?;
    if pending.iter().any(|(p, _)| *p == project_id) {
        return Err(ApiError::Conflict(
            "a request for this project is already pending".into(),
        ));
    }
    if pending.len() as i64 >= MAX_PENDING_PER_AGENT {
        let t = now();
        let wait = pending.first().map_or(1, |(_, e)| (e - t).max(1));
        return Err(ApiError::TooManyAttempts {
            retry_after_secs: wait as u64,
        });
    }

    let id = uuid::Uuid::new_v4().to_string();
    let created_at = now();
    let expires_at = created_at + PENDING_TTL_SECS;
    sqlx::query(
        "INSERT INTO access_requests (id, agent_id, project_id, reason, ttl_secs, status, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7)",
    )
    .bind(&id)
    .bind(&agent.id)
    .bind(&project_id)
    .bind(&reason)
    .bind(ttl_secs)
    .bind(created_at)
    .bind(expires_at)
    .execute(&state.db)
    .await?;
    audit(
        &state.db,
        &format!("agent:{}", agent.id),
        "access.request",
        Some(&project_id),
        None,
        true,
    )
    .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(Created {
            id,
            status: "pending",
            expires_at,
        }),
    ))
}

/// Only the agent that made the request can read it; anyone else gets `404`.
pub async fn get_for_agent(
    agent: Agent,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<AgentView>> {
    expire_stale(&state.db).await?;
    let row: Option<(String, String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT status, project_id, ttl_secs, decided_at FROM access_requests
         WHERE id = $1 AND agent_id = $2",
    )
    .bind(&id)
    .bind(&agent.id)
    .fetch_optional(&state.db)
    .await?;
    let (status, project_id, ttl_secs, decided_at) = row.ok_or(ApiError::NotFound)?;
    let granted_until = if status == "approved" {
        let grant: Option<(Option<i64>,)> = sqlx::query_as(
            "SELECT expires_at FROM agent_projects WHERE agent_id = $1 AND project_id = $2",
        )
        .bind(&agent.id)
        .bind(&project_id)
        .fetch_optional(&state.db)
        .await?;
        match grant {
            Some((until,)) => until,
            None => decided_at.map(|d| d + ttl_secs),
        }
    } else {
        None
    };
    Ok(Json(AgentView {
        id,
        status,
        project_id,
        granted_until,
    }))
}

/// Oldest first. With `status=pending`, requests of revoked or expired agents are left out.
pub async fn list(
    _: Owner,
    State(state): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<OwnerView>>> {
    if let Some(s) = &q.status
        && !matches!(s.as_str(), "pending" | "approved" | "denied" | "expired")
    {
        return Err(ApiError::BadRequest(
            "status must be pending, approved, denied or expired".into(),
        ));
    }
    expire_stale(&state.db).await?;
    let rows: Vec<OwnerView> = sqlx::query_as(
        "SELECT r.id, r.agent_id, a.name AS agent_name, r.project_id, p.name AS project_name,
                r.reason, r.ttl_secs, r.status, r.created_at, r.expires_at
         FROM access_requests r
         JOIN agents a ON a.id = r.agent_id
         JOIN projects p ON p.id = r.project_id
         WHERE ($1 = '' OR r.status = $1)
           AND (r.status <> 'pending'
                OR (a.revoked_at IS NULL AND (a.expires_at IS NULL OR a.expires_at > $2)))
         ORDER BY r.created_at, r.id
         LIMIT 500",
    )
    .bind(q.status.as_deref().unwrap_or(""))
    .bind(now())
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

struct Decided {
    project_id: String,
}

/// Moves a pending request to `status` in one transaction; on approval, also grants access.
async fn decide(state: &AppState, id: &str, approve: bool) -> ApiResult<Decided> {
    expire_stale(&state.db).await?;
    let t = now();
    let mut tx = state.db.begin().await?;
    let row: Option<(String, String, i64, String, i64)> = sqlx::query_as(
        "SELECT r.agent_id, r.project_id, r.ttl_secs, r.status,
                CASE WHEN a.revoked_at IS NULL AND (a.expires_at IS NULL OR a.expires_at > $2)
                     THEN 1 ELSE 0 END
         FROM access_requests r JOIN agents a ON a.id = r.agent_id WHERE r.id = $1",
    )
    .bind(id)
    .bind(t)
    .fetch_optional(&mut *tx)
    .await?;
    let (agent_id, project_id, ttl_secs, current, agent_active) = row.ok_or(ApiError::NotFound)?;
    if current != "pending" {
        return Err(ApiError::Conflict(format!("the request is {current}")));
    }
    if approve && agent_active == 0 {
        return Err(ApiError::Conflict("the agent is revoked or expired".into()));
    }
    // Conditional, so that two concurrent decisions cannot both succeed.
    let done = sqlx::query(
        "UPDATE access_requests SET status = $1, decided_at = $2
         WHERE id = $3 AND status = 'pending' AND expires_at > $2",
    )
    .bind(if approve { "approved" } else { "denied" })
    .bind(t)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::Conflict(
            "the request is no longer pending".into(),
        ));
    }
    if approve {
        // A permanent grant stays permanent; a longer temporary one is not shortened.
        sqlx::query(
            "INSERT INTO agent_projects (agent_id, project_id, expires_at) VALUES ($1, $2, $3)
             ON CONFLICT (agent_id, project_id) DO UPDATE SET expires_at = CASE
                 WHEN agent_projects.expires_at IS NULL THEN NULL
                 WHEN agent_projects.expires_at > excluded.expires_at THEN agent_projects.expires_at
                 ELSE excluded.expires_at END",
        )
        .bind(&agent_id)
        .bind(&project_id)
        .bind(t + ttl_secs)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Decided { project_id })
}

pub async fn approve(
    _: Owner,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<()> {
    let Decided { project_id } = decide(&state, &id, true).await?;
    audit(
        &state.db,
        "owner",
        "access.approve",
        Some(&project_id),
        None,
        true,
    )
    .await?;
    Ok(())
}

pub async fn deny(
    _: Owner,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<()> {
    let Decided { project_id } = decide(&state, &id, false).await?;
    audit(
        &state.db,
        "owner",
        "access.deny",
        Some(&project_id),
        None,
        true,
    )
    .await?;
    Ok(())
}
