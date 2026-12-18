use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::SqlitePool;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Records an access attempt. Never receives a secret value.
pub async fn audit(
    db: &SqlitePool,
    actor: &str,
    action: &str,
    project_id: Option<&str>,
    secret_name: Option<&str>,
    allowed: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit (at, actor, action, project_id, secret_name, allowed) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(now())
    .bind(actor)
    .bind(action)
    .bind(project_id)
    .bind(secret_name)
    .bind(allowed)
    .execute(db)
    .await
    .map(|_| ())
}

/// Secret names become environment variable names, so they follow the same rules.
pub fn valid_secret_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_uppercase() || c == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && name.len() <= 128
}
