use std::net::IpAddr;
use std::time::Instant;

use axum::Json;
use axum::extract::State;
use darkey_core::{NewVault, Vault, VaultHeader};
use serde::{Deserialize, Serialize};

use crate::auth::{ClientIp, OWNER_PREFIX, Owner, hash_token, new_token};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, OWNER_SESSION_TTL};
use crate::util::audit;

const MIN_PASSWORD_LEN: usize = 12;
const MAX_USERNAME_LEN: usize = 64;

#[derive(Deserialize)]
pub struct InitRequest {
    password: String,
    #[serde(default)]
    username: Option<String>,
}

#[derive(Serialize)]
pub struct InitResponse {
    /// Shown once. The server keeps no copy.
    recovery_phrase: String,
    token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockRequest {
    Password(String),
    RecoveryPhrase(String),
}

#[derive(Serialize)]
pub struct UnlockResponse {
    token: String,
}

#[derive(Serialize)]
pub struct StatusResponse {
    initialized: bool,
    unlocked: bool,
    username: Option<String>,
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    new_password: String,
}

async fn load_header(state: &AppState) -> ApiResult<Option<VaultHeader>> {
    let row: Option<(String,)> = sqlx::query_as("SELECT header FROM vault WHERE id = 1")
        .fetch_optional(&state.db)
        .await?;
    row.map(|(h,)| serde_json::from_str(&h).map_err(Into::into))
        .transpose()
}

async fn open_session(state: &AppState, vault: Vault) -> ApiResult<String> {
    let token = new_token(OWNER_PREFIX)?;
    *state.vault.write().await = Some(vault);
    state
        .owner_sessions
        .lock()
        .await
        .insert(hash_token(&token), Instant::now() + OWNER_SESSION_TTL);
    Ok(token)
}

/// Trimmed, 1 to 64 characters, no control characters.
fn normalize_username(raw: &str) -> ApiResult<String> {
    let name = raw.trim();
    let len = name.chars().count();
    if len == 0 || len > MAX_USERNAME_LEN || name.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(format!(
            "username must be 1 to {MAX_USERNAME_LEN} characters, without control characters"
        )));
    }
    Ok(name.to_owned())
}

pub async fn status(State(state): State<AppState>) -> ApiResult<Json<StatusResponse>> {
    let row: Option<(Option<String>,)> = sqlx::query_as("SELECT username FROM vault WHERE id = 1")
        .fetch_optional(&state.db)
        .await?;
    Ok(Json(StatusResponse {
        initialized: row.is_some(),
        unlocked: state.vault.read().await.is_some(),
        username: row.and_then(|(u,)| u),
    }))
}

fn begin_attempt(state: &AppState, ip: Option<IpAddr>) -> ApiResult<()> {
    state
        .auth_limiter
        .begin(ip)
        .map_err(|wait| ApiError::TooManyAttempts {
            retry_after_secs: wait.as_secs() + u64::from(wait.subsec_nanos() > 0),
        })
}

pub async fn init(
    ClientIp(ip): ClientIp,
    State(state): State<AppState>,
    Json(req): Json<InitRequest>,
) -> ApiResult<Json<InitResponse>> {
    begin_attempt(&state, ip)?;
    if req.password.chars().count() < MIN_PASSWORD_LEN {
        return Err(ApiError::BadRequest(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    let username = req
        .username
        .as_deref()
        .map(normalize_username)
        .transpose()?;
    if load_header(&state).await?.is_some() {
        return Err(ApiError::AlreadyInitialized);
    }
    let kdf = state.kdf;
    let vault_id = uuid::Uuid::new_v4().to_string();
    let NewVault {
        header,
        vault,
        recovery_phrase,
    } = tokio::task::spawn_blocking(move || Vault::create(&vault_id, &req.password, kdf))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))??;

    let inserted = sqlx::query(
        "INSERT INTO vault (id, header, username) VALUES (1, $1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(serde_json::to_string(&header)?)
    .bind(username)
    .execute(&state.db)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(ApiError::AlreadyInitialized);
    }
    state.auth_limiter.succeeded(ip);
    audit(&state.db, "owner", "vault.init", None, None, true).await?;
    Ok(Json(InitResponse {
        recovery_phrase: recovery_phrase.as_str().to_owned(),
        token: open_session(&state, vault).await?,
    }))
}

pub async fn unlock(
    ClientIp(ip): ClientIp,
    State(state): State<AppState>,
    Json(req): Json<UnlockRequest>,
) -> ApiResult<Json<UnlockResponse>> {
    begin_attempt(&state, ip)?;
    let header = load_header(&state).await?.ok_or(ApiError::NotInitialized)?;
    let (via, result) = tokio::task::spawn_blocking(move || match req {
        UnlockRequest::Password(p) => ("password", header.unlock_with_password(&p)),
        UnlockRequest::RecoveryPhrase(p) => ("recovery", header.unlock_with_recovery(&p)),
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?;
    let action = format!("vault.unlock.{via}");
    match result {
        Ok(vault) => {
            state.auth_limiter.succeeded(ip);
            audit(&state.db, "owner", &action, None, None, true).await?;
            Ok(Json(UnlockResponse {
                token: open_session(&state, vault).await?,
            }))
        }
        Err(e) => {
            audit(&state.db, "owner", &action, None, None, false).await?;
            Err(e.into())
        }
    }
}

pub async fn lock(_: Owner, State(state): State<AppState>) -> ApiResult<()> {
    *state.vault.write().await = None;
    state.owner_sessions.lock().await.clear();
    audit(&state.db, "owner", "vault.lock", None, None, true).await?;
    Ok(())
}

pub async fn change_password(
    _: Owner,
    State(state): State<AppState>,
    Json(req): Json<ChangePasswordRequest>,
) -> ApiResult<()> {
    if req.new_password.chars().count() < MIN_PASSWORD_LEN {
        return Err(ApiError::BadRequest(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    let mut header = load_header(&state).await?.ok_or(ApiError::NotInitialized)?;
    let guard = state.vault.read().await;
    let vault = guard.as_ref().ok_or(ApiError::Locked)?;
    header.change_password(vault, &req.new_password)?;
    sqlx::query("UPDATE vault SET header = $1 WHERE id = 1")
        .bind(serde_json::to_string(&header)?)
        .execute(&state.db)
        .await?;
    audit(
        &state.db,
        "owner",
        "vault.change_password",
        None,
        None,
        true,
    )
    .await?;
    Ok(())
}
