use std::time::{SystemTime, UNIX_EPOCH};

use crate::db::Db;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Records an access attempt. Never receives a secret value.
pub async fn audit(
    db: &Db,
    actor: &str,
    action: &str,
    project_id: Option<&str>,
    secret_name: Option<&str>,
    allowed: bool,
) -> Result<(), sqlx::Error> {
    audit_detail(db, actor, action, project_id, secret_name, allowed, None).await
}

/// [`audit`] with extra context, such as the duration of an approved access. Never a value.
pub async fn audit_detail(
    db: &Db,
    actor: &str,
    action: &str,
    project_id: Option<&str>,
    secret_name: Option<&str>,
    allowed: bool,
    detail: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit (at, actor, action, project_id, secret_name, allowed, detail) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(now())
    .bind(actor)
    .bind(action)
    .bind(project_id)
    .bind(secret_name)
    .bind(allowed)
    .bind(detail)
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

/// Largest file secret, decoded.
pub const MAX_FILE_SIZE: usize = 1024 * 1024;

/// Original name of a file secret. The CLI writes the file under this name, so it must stay a
/// single path component: 1 to 255 characters, no `/`, `\`, control characters, `.` or `..`.
pub fn valid_filename(name: &str) -> bool {
    let len = name.chars().count();
    (1..=255).contains(&len)
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
}
