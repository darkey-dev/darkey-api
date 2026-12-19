//! Access requests: an agent asks for one secret of a project it may not use (or no longer may),
//! or for the whole project, with a reason; the owner approves or denies it, typically from the
//! desktop app's popup, and chooses how long the access lasts. An approval grants what was asked
//! and nothing more, always for a limited time.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use crate::auth::{Agent, Owner};
use crate::db::Db;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::util::{audit, audit_detail, now};

/// How long a request waits for the owner before it reads as `expired`.
pub const PENDING_TTL_SECS: i64 = 600;
pub const MAX_PENDING_PER_AGENT: i64 = 3;
const MAX_REASON_LEN: usize = 500;
const DEFAULT_GRANT_SECS: i64 = 3600;
/// Bounds of the duration an agent may suggest.
const MIN_GRANT_SECS: i64 = 60;
pub const MAX_GRANT_SECS: i64 = 90 * 86_400;
/// Bounds of the duration the owner may choose when approving.
const MIN_APPROVED_SECS: i64 = 3600;

#[derive(Deserialize)]
pub struct CreateRequest {
    /// Project id or name.
    project: String,
    /// The secret's name: an approval grants this secret only. Absent or `null`: the whole
    /// project.
    secret: Option<String>,
    reason: String,
    /// How long the agent suggests access should last; the owner chooses when approving.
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
    /// `None` when the request is for the whole project.
    secret: Option<String>,
    /// When the access granted by an approval ends; `None` while not approved, or when the agent
    /// has permanent access to the project anyway.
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
    secret_name: Option<String>,
    reason: String,
    ttl_secs: i64,
    /// The duration the owner chose, once approved.
    granted_ttl_secs: Option<i64>,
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
    let secret = match req.secret.as_deref().map(str::trim) {
        None => None,
        Some("") => {
            return Err(ApiError::BadRequest(
                "secret must be a name, or absent to ask for the whole project".into(),
            ));
        }
        Some(name) => {
            let exists: Option<(String,)> =
                sqlx::query_as("SELECT name FROM secrets WHERE project_id = $1 AND name = $2")
                    .bind(&project_id)
                    .bind(name)
                    .fetch_optional(&state.db)
                    .await?;
            Some(exists.ok_or(ApiError::NotFound)?.0)
        }
    };
    if agent.projects.contains(&project_id) {
        return Err(ApiError::Conflict(
            "the agent already has access to this project".into(),
        ));
    }
    if let Some(name) = &secret
        && granted_secrets(&state.db, &agent.id, &project_id)
            .await?
            .contains(name)
    {
        return Err(ApiError::Conflict(
            "the agent already has access to this secret".into(),
        ));
    }

    expire_stale(&state.db).await?;
    let pending: Vec<(String, Option<String>, i64)> = sqlx::query_as(
        "SELECT project_id, secret_name, expires_at FROM access_requests
         WHERE agent_id = $1 AND status = 'pending' ORDER BY expires_at",
    )
    .bind(&agent.id)
    .fetch_all(&state.db)
    .await?;
    if pending
        .iter()
        .any(|(p, s, _)| *p == project_id && *s == secret)
    {
        return Err(ApiError::Conflict(if secret.is_some() {
            "a request for this secret is already pending".into()
        } else {
            "a request for this project is already pending".into()
        }));
    }
    if pending.len() as i64 >= MAX_PENDING_PER_AGENT {
        let t = now();
        let wait = pending.first().map_or(1, |(_, _, e)| (e - t).max(1));
        return Err(ApiError::TooManyAttempts {
            retry_after_secs: wait as u64,
        });
    }

    let id = uuid::Uuid::new_v4().to_string();
    let created_at = now();
    let expires_at = created_at + PENDING_TTL_SECS;
    sqlx::query(
        "INSERT INTO access_requests (id, agent_id, project_id, secret_name, reason, ttl_secs, status, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8)",
    )
    .bind(&id)
    .bind(&agent.id)
    .bind(&project_id)
    .bind(&secret)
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
        secret.as_deref(),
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

#[derive(sqlx::FromRow)]
struct RequestRow {
    status: String,
    project_id: String,
    secret: Option<String>,
    ttl_secs: i64,
    granted_ttl_secs: Option<i64>,
    decided_at: Option<i64>,
}

/// Only the agent that made the request can read it; anyone else gets `404`.
pub async fn get_for_agent(
    agent: Agent,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<AgentView>> {
    expire_stale(&state.db).await?;
    let row: Option<RequestRow> = sqlx::query_as(
        "SELECT status, project_id, secret_name AS secret, ttl_secs, granted_ttl_secs, decided_at
         FROM access_requests
         WHERE id = $1 AND agent_id = $2",
    )
    .bind(&id)
    .bind(&agent.id)
    .fetch_optional(&state.db)
    .await?;
    let RequestRow {
        status,
        project_id,
        secret,
        ttl_secs,
        granted_ttl_secs,
        decided_at,
    } = row.ok_or(ApiError::NotFound)?;
    let granted_until = if status == "approved" {
        // A later approval for the same secret or project may have extended the grant.
        let grant: Option<(Option<i64>,)> =
            match &secret {
                Some(name) => {
                    sqlx::query_as(
                        "SELECT expires_at FROM agent_secret_grants
                     WHERE agent_id = $1 AND project_id = $2 AND secret_name = $3",
                    )
                    .bind(&agent.id)
                    .bind(&project_id)
                    .bind(name)
                    .fetch_optional(&state.db)
                    .await?
                }
                None => sqlx::query_as(
                    "SELECT expires_at FROM agent_projects WHERE agent_id = $1 AND project_id = $2",
                )
                .bind(&agent.id)
                .bind(&project_id)
                .fetch_optional(&state.db)
                .await?,
            };
        match grant {
            Some((until,)) => until,
            None => decided_at.map(|d| d + granted_ttl_secs.unwrap_or(ttl_secs)),
        }
    } else {
        None
    };
    Ok(Json(AgentView {
        id,
        status,
        project_id,
        secret,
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
                r.secret_name, r.reason, r.ttl_secs, r.granted_ttl_secs, r.status, r.created_at,
                r.expires_at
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
    secret_name: Option<String>,
    /// On approval: the duration granted, and when the access now ends (`None`: permanent).
    granted: Option<(i64, Option<i64>)>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ApproveBody {
    /// The duration the owner chose; defaults to the one the agent suggested.
    ttl_secs: Option<i64>,
}

#[derive(Serialize)]
pub struct Approved {
    id: String,
    status: &'static str,
    granted_ttl_secs: i64,
    /// `None` when the agent has permanent access to the project anyway.
    granted_until: Option<i64>,
}

/// Secrets of `project_id` that `agent_id` may resolve through a per-secret grant, now.
pub async fn granted_secrets(db: &Db, agent_id: &str, project_id: &str) -> ApiResult<Vec<String>> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT secret_name FROM agent_secret_grants
         WHERE agent_id = $1 AND project_id = $2 AND expires_at > $3 ORDER BY secret_name",
    )
    .bind(agent_id)
    .bind(project_id)
    .bind(now())
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|(s,)| s).collect())
}

/// Moves a pending request to `status` in one transaction; on approval, also grants the one
/// secret it names, or the whole project when it names none, for `ttl` (the owner's choice) or
/// else the duration the agent suggested.
async fn decide(state: &AppState, id: &str, approve: bool, ttl: Option<i64>) -> ApiResult<Decided> {
    expire_stale(&state.db).await?;
    let t = now();
    let mut tx = state.db.begin().await?;
    let row: Option<(String, String, Option<String>, i64, String, i64)> = sqlx::query_as(
        "SELECT r.agent_id, r.project_id, r.secret_name, r.ttl_secs, r.status,
                CASE WHEN a.revoked_at IS NULL AND (a.expires_at IS NULL OR a.expires_at > $2)
                     THEN 1 ELSE 0 END
         FROM access_requests r JOIN agents a ON a.id = r.agent_id WHERE r.id = $1",
    )
    .bind(id)
    .bind(t)
    .fetch_optional(&mut *tx)
    .await?;
    let (agent_id, project_id, secret_name, ttl_secs, current, agent_active) =
        row.ok_or(ApiError::NotFound)?;
    if current != "pending" {
        return Err(ApiError::Conflict(format!("the request is {current}")));
    }
    if approve && agent_active == 0 {
        return Err(ApiError::Conflict("the agent is revoked or expired".into()));
    }
    if let (true, Some(secret)) = (approve, &secret_name) {
        let exists: Option<(String,)> =
            sqlx::query_as("SELECT name FROM secrets WHERE project_id = $1 AND name = $2")
                .bind(&project_id)
                .bind(secret)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            return Err(ApiError::Conflict("the secret no longer exists".into()));
        }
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
    let ttl = ttl.unwrap_or(ttl_secs);
    let mut granted = None;
    if approve {
        sqlx::query("UPDATE access_requests SET granted_ttl_secs = $1 WHERE id = $2")
            .bind(ttl)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        granted = Some((
            ttl,
            grant(
                &mut tx,
                &agent_id,
                &project_id,
                secret_name.as_deref(),
                t + ttl,
            )
            .await?,
        ));
    }
    tx.commit().await?;
    Ok(Decided {
        project_id,
        secret_name,
        granted,
    })
}

/// Opens `secret` of `project_id` to the agent until `until`, or the whole project when `secret`
/// is `None`. A longer grant is not shortened, and permanent project access stays permanent.
/// Returns when the access now ends (`None`: permanent).
async fn grant(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    agent_id: &str,
    project_id: &str,
    secret: Option<&str>,
    until: i64,
) -> ApiResult<Option<i64>> {
    let Some(secret) = secret else {
        sqlx::query(
            "INSERT INTO agent_projects (agent_id, project_id, expires_at) VALUES ($1, $2, $3)
             ON CONFLICT (agent_id, project_id) DO UPDATE SET expires_at = CASE
                 WHEN agent_projects.expires_at IS NULL THEN NULL
                 WHEN agent_projects.expires_at > excluded.expires_at
                 THEN agent_projects.expires_at ELSE excluded.expires_at END",
        )
        .bind(agent_id)
        .bind(project_id)
        .bind(until)
        .execute(&mut **tx)
        .await?;
        let (until,): (Option<i64>,) = sqlx::query_as(
            "SELECT expires_at FROM agent_projects WHERE agent_id = $1 AND project_id = $2",
        )
        .bind(agent_id)
        .bind(project_id)
        .fetch_one(&mut **tx)
        .await?;
        return Ok(until);
    };
    sqlx::query(
        "INSERT INTO agent_secret_grants (agent_id, project_id, secret_name, expires_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (agent_id, project_id, secret_name) DO UPDATE SET expires_at = CASE
             WHEN agent_secret_grants.expires_at > excluded.expires_at
             THEN agent_secret_grants.expires_at ELSE excluded.expires_at END",
    )
    .bind(agent_id)
    .bind(project_id)
    .bind(secret)
    .bind(until)
    .execute(&mut **tx)
    .await?;
    let (until,): (i64,) = sqlx::query_as(
        "SELECT expires_at FROM agent_secret_grants
         WHERE agent_id = $1 AND project_id = $2 AND secret_name = $3",
    )
    .bind(agent_id)
    .bind(project_id)
    .bind(secret)
    .fetch_one(&mut **tx)
    .await?;
    Ok(Some(until))
}

/// The body is optional: `{ "ttl_secs": N }`, 1 h to 90 days, overrides the agent's suggestion.
pub async fn approve(
    _: Owner,
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<Approved>> {
    let ApproveBody { ttl_secs } = if body.iter().all(u8::is_ascii_whitespace) {
        ApproveBody::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| ApiError::BadRequest("expected { \"ttl_secs\": <seconds> }".into()))?
    };
    if let Some(ttl) = ttl_secs
        && !(MIN_APPROVED_SECS..=MAX_GRANT_SECS).contains(&ttl)
    {
        return Err(ApiError::BadRequest(format!(
            "ttl_secs must be between {MIN_APPROVED_SECS} and {MAX_GRANT_SECS}"
        )));
    }
    let Decided {
        project_id,
        secret_name,
        granted,
    } = decide(&state, &id, true, ttl_secs).await?;
    let (granted_ttl_secs, granted_until) = granted.expect("approval grants");
    audit_detail(
        &state.db,
        "owner",
        "access.approve",
        Some(&project_id),
        secret_name.as_deref(),
        true,
        Some(&format!("ttl_secs={granted_ttl_secs}")),
    )
    .await?;
    Ok(Json(Approved {
        id,
        status: "approved",
        granted_ttl_secs,
        granted_until,
    }))
}

pub async fn deny(
    _: Owner,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<()> {
    let Decided {
        project_id,
        secret_name,
        ..
    } = decide(&state, &id, false, None).await?;
    audit(
        &state.db,
        "owner",
        "access.deny",
        Some(&project_id),
        secret_name.as_deref(),
        true,
    )
    .await?;
    Ok(())
}
