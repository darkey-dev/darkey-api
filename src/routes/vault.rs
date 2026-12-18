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

#[derive(Deserialize)]
pub struct InitRequest {
    password: String,
    /// Display name of the owner. Optional so that older clients can still create a vault.
    #[serde(default)]
    username: Option<String>,
}

#[derive(Deserialize)]
pub struct OwnerRequest {
    username: String,
}

#[derive(Serialize)]
pub struct OwnerResponse {
    username: Option<String>,
}

const USERNAME_MAX: usize = 32;

/// 2 to 32 characters: letters, digits, `.`, `_` and `-`, starting with a letter or a digit.
/// Kept narrow so it is safe to show anywhere (logs, titles, the shell) without escaping.
fn validate_username(raw: &str) -> ApiResult<String> {
    let name = raw.trim();
    let len = name.chars().count();
    let valid = (2..=USERNAME_MAX).contains(&len)
        && name.chars().next().is_some_and(char::is_alphanumeric)
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if valid {
        Ok(name.to_owned())
    } else {
        Err(ApiError::BadRequest(format!(
            "username must be 2 to {USERNAME_MAX} letters, digits, '.', '_' or '-', starting with a letter or a digit"
        )))
    }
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

pub async fn status(State(state): State<AppState>) -> ApiResult<Json<StatusResponse>> {
    Ok(Json(StatusResponse {
        initialized: load_header(&state).await?.is_some(),
        unlocked: state.vault.read().await.is_some(),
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
    let username = req.username.as_deref().map(validate_username).transpose()?;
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

/// The owner's profile. Behind the owner token: `GET /v1/vault` stays anonymous, and a server
/// exposed on the internet does not hand out its owner's name to anyone who asks.
pub async fn owner(_: Owner, State(state): State<AppState>) -> ApiResult<Json<OwnerResponse>> {
    let row: Option<(Option<String>,)> = sqlx::query_as("SELECT username FROM vault WHERE id = 1")
        .fetch_optional(&state.db)
        .await?;
    let (username,) = row.ok_or(ApiError::NotInitialized)?;
    Ok(Json(OwnerResponse { username }))
}

pub async fn set_owner(
    _: Owner,
    State(state): State<AppState>,
    Json(req): Json<OwnerRequest>,
) -> ApiResult<Json<OwnerResponse>> {
    let username = validate_username(&req.username)?;
    let done = sqlx::query("UPDATE vault SET username = $1 WHERE id = 1")
        .bind(&username)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::NotInitialized);
    }
    audit(&state.db, "owner", "vault.set_username", None, None, true).await?;
    Ok(Json(OwnerResponse {
        username: Some(username),
    }))
}

#[cfg(test)]
mod tests {
    use super::validate_username;

    #[test]
    fn usernames() {
        for ok in ["jules", "  jules  ", "a1", "jean-pierre.d", "Zoé_42"] {
            assert!(validate_username(ok).is_ok(), "{ok}");
        }
        assert_eq!(validate_username("  jules ").unwrap(), "jules");
        for bad in [
            "",
            "j",
            "-jules",
            "_x",
            "a b",
            "jules!",
            "<b>x</b>",
            &"a".repeat(33),
        ] {
            assert!(validate_username(bad).is_err(), "{bad:?}");
        }
    }
}
