use axum::Json;
use axum::extract::{Path, State};
use darkey_core::{ProjectKey, Sealed};
use serde::{Deserialize, Serialize};

use crate::auth::Owner;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::util::{audit, now, valid_secret_name};

#[derive(Serialize)]
pub struct Project {
    id: String,
    name: String,
    created_at: i64,
    rotated_at: Option<i64>,
}

#[derive(Deserialize)]
pub struct CreateProject {
    name: String,
}

#[derive(Serialize)]
pub struct SecretMeta {
    name: String,
    created_at: i64,
    updated_at: i64,
}

#[derive(Deserialize)]
pub struct PutSecret {
    value: String,
}

#[derive(Serialize)]
pub struct SecretValue {
    name: String,
    value: String,
}

pub(crate) async fn project_key(state: &AppState, project_id: &str) -> ApiResult<ProjectKey> {
    let row: Option<(String,)> = sqlx::query_as("SELECT wrapped_key FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_optional(&state.db)
        .await?;
    let wrapped: Sealed = serde_json::from_str(&row.ok_or(ApiError::NotFound)?.0)?;
    let guard = state.vault.read().await;
    let vault = guard.as_ref().ok_or(ApiError::Locked)?;
    Ok(vault.open_project_key(project_id, &wrapped)?)
}

pub async fn list(_: Owner, State(state): State<AppState>) -> ApiResult<Json<Vec<Project>>> {
    let rows: Vec<(String, String, i64, Option<i64>)> =
        sqlx::query_as("SELECT id, name, created_at, rotated_at FROM projects ORDER BY name")
            .fetch_all(&state.db)
            .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, name, created_at, rotated_at)| Project {
                id,
                name,
                created_at,
                rotated_at,
            })
            .collect(),
    ))
}

pub async fn create(
    _: Owner,
    State(state): State<AppState>,
    Json(req): Json<CreateProject>,
) -> ApiResult<Json<Project>> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ApiError::BadRequest(
            "name must be 1 to 100 characters".into(),
        ));
    }
    let id = uuid::Uuid::new_v4().to_string();
    let wrapped = {
        let guard = state.vault.read().await;
        let vault = guard.as_ref().ok_or(ApiError::Locked)?;
        vault.new_project_key(&id)?.1
    };
    let created_at = now();
    sqlx::query("INSERT INTO projects (id, name, wrapped_key, created_at) VALUES ($1, $2, $3, $4)")
        .bind(&id)
        .bind(name)
        .bind(serde_json::to_string(&wrapped)?)
        .bind(created_at)
        .execute(&state.db)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(d) if d.is_unique_violation() => {
                ApiError::Conflict("a project with this name already exists".into())
            }
            e => e.into(),
        })?;
    audit(&state.db, "owner", "project.create", Some(&id), None, true).await?;
    Ok(Json(Project {
        id,
        name: name.to_owned(),
        created_at,
        rotated_at: None,
    }))
}

pub async fn delete(
    _: Owner,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<()> {
    let done = sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(&id)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    audit(&state.db, "owner", "project.delete", Some(&id), None, true).await?;
    Ok(())
}

/// Replaces the project key and re-encrypts every secret of the project in one transaction.
pub async fn rotate(
    _: Owner,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<()> {
    let old = project_key(&state, &id).await?;
    let (new, wrapped) = {
        let guard = state.vault.read().await;
        let vault = guard.as_ref().ok_or(ApiError::Locked)?;
        vault.new_project_key(&id)?
    };
    let mut tx = state.db.begin().await?;
    let secrets: Vec<(String, String)> =
        sqlx::query_as("SELECT name, sealed FROM secrets WHERE project_id = $1")
            .bind(&id)
            .fetch_all(&mut *tx)
            .await?;
    for (name, sealed) in secrets {
        let value = old.decrypt_secret(&name, &serde_json::from_str(&sealed)?)?;
        sqlx::query("UPDATE secrets SET sealed = $1 WHERE project_id = $2 AND name = $3")
            .bind(serde_json::to_string(&new.encrypt_secret(&name, &value)?)?)
            .bind(&id)
            .bind(&name)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("UPDATE projects SET wrapped_key = $1, rotated_at = $2 WHERE id = $3")
        .bind(serde_json::to_string(&wrapped)?)
        .bind(now())
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    audit(&state.db, "owner", "project.rotate", Some(&id), None, true).await?;
    Ok(())
}

pub async fn list_secrets(
    _: Owner,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<SecretMeta>>> {
    let rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT name, created_at, updated_at FROM secrets WHERE project_id = $1 ORDER BY name",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(name, created_at, updated_at)| SecretMeta {
                name,
                created_at,
                updated_at,
            })
            .collect(),
    ))
}

pub async fn put_secret(
    _: Owner,
    State(state): State<AppState>,
    Path((id, name)): Path<(String, String)>,
    Json(req): Json<PutSecret>,
) -> ApiResult<()> {
    if !valid_secret_name(&name) {
        return Err(ApiError::BadRequest(
            "secret names use A-Z, 0-9 and _, and do not start with a digit".into(),
        ));
    }
    let key = project_key(&state, &id).await?;
    let sealed = serde_json::to_string(&key.encrypt_secret(&name, &req.value)?)?;
    let t = now();
    sqlx::query(
        "INSERT INTO secrets (project_id, name, sealed, created_at, updated_at) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (project_id, name) DO UPDATE SET sealed = excluded.sealed, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&name)
    .bind(sealed)
    .bind(t)
    .bind(t)
    .execute(&state.db)
    .await?;
    audit(
        &state.db,
        "owner",
        "secret.put",
        Some(&id),
        Some(&name),
        true,
    )
    .await?;
    Ok(())
}

/// Only the owner can read a value back. Agents never get this route.
pub async fn get_secret(
    _: Owner,
    State(state): State<AppState>,
    Path((id, name)): Path<(String, String)>,
) -> ApiResult<Json<SecretValue>> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT sealed FROM secrets WHERE project_id = $1 AND name = $2")
            .bind(&id)
            .bind(&name)
            .fetch_optional(&state.db)
            .await?;
    let sealed: Sealed = serde_json::from_str(&row.ok_or(ApiError::NotFound)?.0)?;
    let value = project_key(&state, &id)
        .await?
        .decrypt_secret(&name, &sealed)?;
    audit(
        &state.db,
        "owner",
        "secret.reveal",
        Some(&id),
        Some(&name),
        true,
    )
    .await?;
    Ok(Json(SecretValue {
        name,
        value: value.as_str().to_owned(),
    }))
}

pub async fn delete_secret(
    _: Owner,
    State(state): State<AppState>,
    Path((id, name)): Path<(String, String)>,
) -> ApiResult<()> {
    let done = sqlx::query("DELETE FROM secrets WHERE project_id = $1 AND name = $2")
        .bind(&id)
        .bind(&name)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    audit(
        &state.db,
        "owner",
        "secret.delete",
        Some(&id),
        Some(&name),
        true,
    )
    .await?;
    Ok(())
}
