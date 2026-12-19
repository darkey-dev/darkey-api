//! Bearer tokens. Owner sessions live in memory; agent tokens are stored as SHA-256 hashes.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::util::now;

pub const OWNER_PREFIX: &str = "dk_owner_";
pub const AGENT_PREFIX: &str = "dk_agent_";

pub fn new_token(prefix: &str) -> ApiResult<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes)))
}

pub fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub fn hash_hex(token: &str) -> String {
    hash_token(token)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn bearer(parts: &Parts) -> Option<&str> {
    parts
        .headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// Peer address, when the server was started with
/// `into_make_service_with_connect_info::<SocketAddr>()`. Proxy headers are not trusted.
pub struct ClientIp(pub Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(ClientIp(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(addr)| addr.ip()),
        ))
    }
}

/// The vault owner, authenticated by a session token from `/v1/vault/unlock`.
pub struct Owner;

impl FromRequestParts<AppState> for Owner {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> ApiResult<Self> {
        let token = bearer(parts)
            .filter(|t| t.starts_with(OWNER_PREFIX))
            .ok_or(ApiError::Unauthorized)?;
        let mut sessions = state.owner_sessions.lock().await;
        let now = Instant::now();
        sessions.retain(|_, exp| *exp > now);
        if sessions.contains_key(&hash_token(token)) {
            Ok(Owner)
        } else {
            Err(ApiError::Unauthorized)
        }
    }
}

/// An agent, authenticated by its long-lived token. Carries the projects it may use now:
/// time-limited grants whose `expires_at` has passed are left out.
pub struct Agent {
    pub id: String,
    pub projects: Vec<String>,
}

impl FromRequestParts<AppState> for Agent {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> ApiResult<Self> {
        let token = bearer(parts)
            .filter(|t| t.starts_with(AGENT_PREFIX))
            .ok_or(ApiError::Unauthorized)?;
        let row: Option<(String, Option<i64>, Option<i64>)> =
            sqlx::query_as("SELECT id, expires_at, revoked_at FROM agents WHERE token_hash = $1")
                .bind(hash_hex(token))
                .fetch_optional(&state.db)
                .await?;
        let (id, expires_at, revoked_at) = row.ok_or(ApiError::Unauthorized)?;
        if revoked_at.is_some() || expires_at.is_some_and(|e| e <= now()) {
            return Err(ApiError::Unauthorized);
        }
        let projects: Vec<(String,)> = sqlx::query_as(
            "SELECT project_id FROM agent_projects
             WHERE agent_id = $1 AND (expires_at IS NULL OR expires_at > $2)",
        )
        .bind(&id)
        .bind(now())
        .fetch_all(&state.db)
        .await?;
        Ok(Agent {
            id,
            projects: projects.into_iter().map(|(p,)| p).collect(),
        })
    }
}
