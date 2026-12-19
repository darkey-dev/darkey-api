use axum::Json;
use axum::extract::{Path, State};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use darkey_core::{ProjectKey, Sealed};
use serde::{Deserialize, Serialize};

use crate::auth::Owner;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::util::{MAX_FILE_SIZE, audit, now, valid_filename, valid_secret_name};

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

#[derive(Serialize, sqlx::FromRow)]
pub struct SecretMeta {
    name: String,
    kind: String,
    filename: Option<String>,
    size: Option<i64>,
    created_at: i64,
    updated_at: i64,
}

/// `{value}` (text) or `{kind: "file", filename, content_b64}`.
#[derive(Deserialize)]
pub struct PutSecret {
    #[serde(default)]
    kind: Option<String>,
    value: Option<String>,
    filename: Option<String>,
    content_b64: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecretValue {
    Text {
        name: String,
        value: String,
    },
    File {
        name: String,
        filename: String,
        content_b64: String,
    },
}

/// What gets sealed, and the columns stored next to it.
struct NewSecret {
    kind: &'static str,
    /// For files, the standard base64 of the bytes.
    plaintext: String,
    filename: Option<String>,
    size: Option<i64>,
}

impl PutSecret {
    fn into_new_secret(self) -> ApiResult<NewSecret> {
        match self.kind.as_deref().unwrap_or("text") {
            "text" => {
                let value = self
                    .value
                    .ok_or_else(|| ApiError::BadRequest("value is required".into()))?;
                Ok(NewSecret {
                    kind: "text",
                    plaintext: value,
                    filename: None,
                    size: None,
                })
            }
            "file" => {
                let (Some(filename), Some(content_b64)) = (self.filename, self.content_b64) else {
                    return Err(ApiError::BadRequest(
                        "a file secret needs filename and content_b64".into(),
                    ));
                };
                if !valid_filename(&filename) {
                    return Err(ApiError::BadRequest(
                        "filename must be 1 to 255 characters, without /, \\, control characters, . or ..".into(),
                    ));
                }
                // Checked before decoding, so an oversized upload is never decoded.
                if content_b64.len() > MAX_FILE_SIZE.div_ceil(3) * 4 {
                    return Err(file_too_large());
                }
                let bytes = STANDARD.decode(content_b64.as_bytes()).map_err(|_| {
                    ApiError::BadRequest(
                        "content_b64 is not valid base64 (standard, padded)".into(),
                    )
                })?;
                if bytes.len() > MAX_FILE_SIZE {
                    return Err(file_too_large());
                }
                Ok(NewSecret {
                    kind: "file",
                    // Re-encoded so that the stored form is canonical.
                    plaintext: STANDARD.encode(&bytes),
                    filename: Some(filename),
                    size: Some(bytes.len() as i64),
                })
            }
            _ => Err(ApiError::BadRequest(
                "kind must be \"text\" or \"file\"".into(),
            )),
        }
    }
}

fn file_too_large() -> ApiError {
    ApiError::BadRequest("file is too large: 1 MiB (1048576 bytes) at most".into())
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
    let rows: Vec<SecretMeta> = sqlx::query_as(
        "SELECT name, kind, filename, size, created_at, updated_at
         FROM secrets WHERE project_id = $1 ORDER BY name",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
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
    let secret = req.into_new_secret()?;
    let key = project_key(&state, &id).await?;
    let sealed = serde_json::to_string(&key.encrypt_secret(&name, &secret.plaintext)?)?;
    let t = now();
    sqlx::query(
        "INSERT INTO secrets (project_id, name, sealed, kind, filename, size, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (project_id, name) DO UPDATE SET sealed = excluded.sealed, kind = excluded.kind,
             filename = excluded.filename, size = excluded.size, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&name)
    .bind(sealed)
    .bind(secret.kind)
    .bind(secret.filename)
    .bind(secret.size)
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
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT sealed, kind, filename FROM secrets WHERE project_id = $1 AND name = $2",
    )
    .bind(&id)
    .bind(&name)
    .fetch_optional(&state.db)
    .await?;
    let (sealed, kind, filename) = row.ok_or(ApiError::NotFound)?;
    let sealed: Sealed = serde_json::from_str(&sealed)?;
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
    let value = value.as_str().to_owned();
    Ok(Json(match (kind.as_str(), filename) {
        ("file", Some(filename)) => SecretValue::File {
            name,
            filename,
            content_b64: value,
        },
        _ => SecretValue::Text { name, value },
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
    // Its grants go with it (foreign key); a pending request for it can no longer be approved.
    sqlx::query(
        "UPDATE access_requests SET status = 'expired'
         WHERE project_id = $1 AND secret_name = $2 AND status = 'pending'",
    )
    .bind(&id)
    .bind(&name)
    .execute(&state.db)
    .await?;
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
