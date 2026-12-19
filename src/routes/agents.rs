use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use darkey_core::Sealed;
use serde::{Deserialize, Serialize};

use crate::auth::{AGENT_PREFIX, Agent, Owner, hash_hex, new_token};
use crate::error::{ApiError, ApiResult};
use crate::routes::access::granted_secrets;
use crate::routes::projects::project_key;
use crate::state::AppState;
use crate::util::{audit, now};

/// Abilities an agent can be given at creation, beyond using the secrets it has access to.
pub const PERMISSIONS: [&str; 1] = [KEYS_LIST];
/// List every project and the names of its secrets (`GET /v1/agent/catalog`).
pub const KEYS_LIST: &str = "keys.list";

#[derive(Deserialize)]
pub struct CreateAgent {
    name: String,
    projects: Vec<String>,
    /// Among [`PERMISSIONS`]. Absent means none.
    #[serde(default)]
    permissions: Vec<String>,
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
pub struct Grant {
    project_id: String,
    /// `None` means permanent.
    expires_at: Option<i64>,
}

/// One secret opened by an approved access request, until `expires_at`.
#[derive(Serialize)]
pub struct SecretGrant {
    project_id: String,
    secret_name: String,
    expires_at: i64,
}

#[derive(Serialize)]
pub struct AgentInfo {
    id: String,
    name: String,
    /// Projects the agent may use now (ids), as before grants could expire.
    projects: Vec<String>,
    /// The same projects, with when each grant ends.
    grants: Vec<Grant>,
    /// Single secrets opened by approved access requests, still valid.
    secret_grants: Vec<SecretGrant>,
    permissions: Vec<String>,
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
pub struct ResolvedFile {
    filename: String,
    content_b64: String,
}

#[derive(Serialize)]
pub struct ResolveResponse {
    /// Text secrets only.
    secrets: BTreeMap<String, String>,
    files: BTreeMap<String, ResolvedFile>,
}

#[derive(Serialize)]
pub struct MeProject {
    id: String,
    name: String,
    expires_at: Option<i64>,
}

#[derive(Serialize)]
pub struct MeSecret {
    project_id: String,
    project_name: String,
    name: String,
    expires_at: i64,
}

#[derive(Serialize)]
pub struct CatalogSecret {
    name: String,
    kind: String,
    /// Whether the agent may use this secret now (whole project, or a grant on it).
    access: bool,
    /// When that access ends; `None` when permanent or without access.
    expires_at: Option<i64>,
}

#[derive(Serialize)]
pub struct CatalogProject {
    id: String,
    name: String,
    /// `full` (whole project), `partial` (some keys granted one by one) or `none`.
    access: &'static str,
    /// When whole-project access ends; `None` when permanent or not `full`.
    expires_at: Option<i64>,
    secrets: Vec<CatalogSecret>,
}

#[derive(Serialize)]
pub struct Catalog {
    projects: Vec<CatalogProject>,
}

#[derive(Serialize)]
pub struct Me {
    id: String,
    name: String,
    /// Optional abilities, among [`PERMISSIONS`].
    permissions: Vec<String>,
    /// Whole projects.
    projects: Vec<MeProject>,
    /// Single secrets of other projects, granted for a limited time.
    secrets: Vec<MeSecret>,
}

pub async fn create(
    _: Owner,
    State(state): State<AppState>,
    Json(req): Json<CreateAgent>,
) -> ApiResult<Json<CreatedAgent>> {
    if req.name.trim().is_empty() {
        return Err(ApiError::BadRequest("name is required".into()));
    }
    if req.ttl_secs.is_some_and(|t| t <= 0) {
        return Err(ApiError::BadRequest("ttl_secs must be positive".into()));
    }
    if let Some(p) = req
        .permissions
        .iter()
        .find(|p| !PERMISSIONS.contains(&p.as_str()))
    {
        return Err(ApiError::BadRequest(format!(
            "unknown permission {p}, known: {}",
            PERMISSIONS.join(", ")
        )));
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
    for permission in &req.permissions {
        sqlx::query(
            "INSERT INTO agent_permissions (agent_id, permission) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(&id)
        .bind(permission)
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
        let grants: Vec<(String, Option<i64>)> = sqlx::query_as(
            "SELECT project_id, expires_at FROM agent_projects
             WHERE agent_id = $1 AND (expires_at IS NULL OR expires_at > $2) ORDER BY project_id",
        )
        .bind(&id)
        .bind(now())
        .fetch_all(&state.db)
        .await?;
        let secret_grants: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT project_id, secret_name, expires_at FROM agent_secret_grants
             WHERE agent_id = $1 AND expires_at > $2 ORDER BY project_id, secret_name",
        )
        .bind(&id)
        .bind(now())
        .fetch_all(&state.db)
        .await?;
        let permissions = permissions(&state.db, &id).await?;
        out.push(AgentInfo {
            permissions,
            id,
            name,
            projects: grants.iter().map(|(p, _)| p.clone()).collect(),
            grants: grants
                .into_iter()
                .map(|(project_id, expires_at)| Grant {
                    project_id,
                    expires_at,
                })
                .collect(),
            secret_grants: secret_grants
                .into_iter()
                .map(|(project_id, secret_name, expires_at)| SecretGrant {
                    project_id,
                    secret_name,
                    expires_at,
                })
                .collect(),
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
///
/// With the whole project in scope, every secret (or the `names` asked for). Otherwise only the
/// secrets granted one by one by approved access requests, still filtered by `names`.
pub async fn resolve(
    agent: Agent,
    State(state): State<AppState>,
    Json(req): Json<ResolveRequest>,
) -> ApiResult<Json<ResolveResponse>> {
    let actor = format!("agent:{}", agent.id);
    let granted = if agent.projects.contains(&req.project) {
        None
    } else {
        Some(granted_secrets(&state.db, &agent.id, &req.project).await?)
    };
    if let Some(granted) = &granted {
        for name in req.names.iter().filter(|n| !granted.contains(n)) {
            audit(
                &state.db,
                &actor,
                "secret.resolve",
                Some(&req.project),
                Some(name),
                false,
            )
            .await?;
        }
    }
    if granted.as_ref().is_some_and(|g| g.is_empty()) {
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
    let rows: Vec<(String, String, String, Option<String>)> =
        sqlx::query_as("SELECT name, sealed, kind, filename FROM secrets WHERE project_id = $1")
            .bind(&req.project)
            .fetch_all(&state.db)
            .await?;
    let mut secrets = BTreeMap::new();
    let mut files = BTreeMap::new();
    for (name, sealed, kind, filename) in rows {
        if (!req.names.is_empty() && !req.names.contains(&name))
            || granted.as_ref().is_some_and(|g| !g.contains(&name))
        {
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
        let value = value.as_str().to_owned();
        match (kind.as_str(), filename) {
            ("file", Some(filename)) => {
                files.insert(
                    name,
                    ResolvedFile {
                        filename,
                        content_b64: value,
                    },
                );
            }
            _ => {
                secrets.insert(name, value);
            }
        }
    }
    Ok(Json(ResolveResponse { secrets, files }))
}

/// What the agent may use now: projects, single granted secrets and grant ends, never values.
pub async fn me(agent: Agent, State(state): State<AppState>) -> ApiResult<Json<Me>> {
    let (name,): (String,) = sqlx::query_as("SELECT name FROM agents WHERE id = $1")
        .bind(&agent.id)
        .fetch_one(&state.db)
        .await?;
    let rows: Vec<(String, String, Option<i64>)> = sqlx::query_as(
        "SELECT p.id, p.name, ap.expires_at FROM agent_projects ap
         JOIN projects p ON p.id = ap.project_id
         WHERE ap.agent_id = $1 AND (ap.expires_at IS NULL OR ap.expires_at > $2)
         ORDER BY p.name",
    )
    .bind(&agent.id)
    .bind(now())
    .fetch_all(&state.db)
    .await?;
    let secrets: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT p.id, p.name, g.secret_name, g.expires_at FROM agent_secret_grants g
         JOIN projects p ON p.id = g.project_id
         WHERE g.agent_id = $1 AND g.expires_at > $2
         ORDER BY p.name, g.secret_name",
    )
    .bind(&agent.id)
    .bind(now())
    .fetch_all(&state.db)
    .await?;
    let permissions = permissions(&state.db, &agent.id).await?;
    Ok(Json(Me {
        permissions,
        secrets: secrets
            .into_iter()
            .map(|(project_id, project_name, name, expires_at)| MeSecret {
                project_id,
                project_name,
                name,
                expires_at,
            })
            .collect(),
        id: agent.id,
        name,
        projects: rows
            .into_iter()
            .map(|(id, name, expires_at)| MeProject {
                id,
                name,
                expires_at,
            })
            .collect(),
    }))
}

/// Every project and the names of its secrets, with what the agent may use now, so that it can
/// pick what to ask for. Never a value, nor a file name (it can say more than the kind).
pub async fn catalog(agent: Agent, State(state): State<AppState>) -> ApiResult<Json<Catalog>> {
    if !permissions(&state.db, &agent.id)
        .await?
        .iter()
        .any(|p| p == KEYS_LIST)
    {
        audit(
            &state.db,
            &format!("agent:{}", agent.id),
            "agent.catalog",
            None,
            None,
            false,
        )
        .await?;
        return Err(ApiError::Denied(format!(
            "this agent may not list keys (permission {KEYS_LIST}); ask the owner for the key name, or to create an agent with this permission"
        )));
    }
    let t = now();
    let projects: Vec<(String, String)> = sqlx::query_as("SELECT id, name FROM projects")
        .fetch_all(&state.db)
        .await?;
    let secrets: Vec<(String, String, String)> =
        sqlx::query_as("SELECT project_id, name, kind FROM secrets")
            .fetch_all(&state.db)
            .await?;
    let scoped: BTreeMap<String, Option<i64>> = sqlx::query_as(
        "SELECT project_id, expires_at FROM agent_projects
         WHERE agent_id = $1 AND (expires_at IS NULL OR expires_at > $2)",
    )
    .bind(&agent.id)
    .bind(t)
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .collect();
    let granted: BTreeMap<(String, String), i64> = sqlx::query_as(
        "SELECT project_id, secret_name, expires_at FROM agent_secret_grants
         WHERE agent_id = $1 AND expires_at > $2",
    )
    .bind(&agent.id)
    .bind(t)
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|(p, s, e): (String, String, i64)| ((p, s), e))
    .collect();

    let mut out: Vec<CatalogProject> = projects
        .into_iter()
        .map(|(id, name)| {
            let full = scoped.get(&id).copied();
            let mut keys: Vec<CatalogSecret> = secrets
                .iter()
                .filter(|(p, _, _)| *p == id)
                .map(|(_, secret, kind)| {
                    let grant = granted.get(&(id.clone(), secret.clone())).copied();
                    CatalogSecret {
                        name: secret.clone(),
                        kind: kind.clone(),
                        access: full.is_some() || grant.is_some(),
                        // The later of the two ends; permanent project access has none.
                        expires_at: match full {
                            Some(None) => None,
                            Some(Some(p)) => Some(grant.map_or(p, |g| g.max(p))),
                            None => grant,
                        },
                    }
                })
                .collect();
            keys.sort_by(|a, b| a.name.cmp(&b.name));
            let access = if full.is_some() {
                "full"
            } else if keys.iter().any(|k| k.access) {
                "partial"
            } else {
                "none"
            };
            CatalogProject {
                id,
                name,
                access,
                expires_at: full.flatten(),
                secrets: keys,
            }
        })
        .collect();
    // In Rust rather than SQL, so that SQLite and Postgres collations agree.
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    audit(
        &state.db,
        &format!("agent:{}", agent.id),
        "agent.catalog",
        None,
        None,
        true,
    )
    .await?;
    Ok(Json(Catalog { projects: out }))
}

async fn permissions(db: &crate::db::Db, agent_id: &str) -> ApiResult<Vec<String>> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT permission FROM agent_permissions WHERE agent_id = $1 ORDER BY permission",
    )
    .bind(agent_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|(p,)| p).collect())
}
