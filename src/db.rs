//! Storage: SQLite (local mode, the default) or Postgres (VPS mode), behind sqlx's `Any` driver.
//!
//! Queries are written once in the SQL subset both engines share, with `$1`-style placeholders
//! (SQLite accepts them too). Only the schema differs, so each engine has its own migration
//! folder.

use std::path::Path;

use sqlx::AnyPool;
use sqlx::any::{AnyConnectOptions, AnyPoolOptions};
use sqlx::migrate::Migrator;

pub type Db = AnyPool;

static SQLITE_MIGRATIONS: Migrator = sqlx::migrate!("./migrations/sqlite");
static POSTGRES_MIGRATIONS: Migrator = sqlx::migrate!("./migrations/postgres");

/// Opens (creating it if needed) the SQLite database at `path` and runs migrations.
pub async fn open_db(path: &Path) -> Result<Db, sqlx::Error> {
    connect_db(&format!(
        "sqlite:{}?mode=rwc",
        encode_path(&path.to_string_lossy())
    ))
    .await
}

/// Connects to `sqlite:…` or `postgres://…` / `postgresql://…` and runs migrations.
pub async fn connect_db(url: &str) -> Result<Db, sqlx::Error> {
    sqlx::any::install_default_drivers();
    let opts: AnyConnectOptions = url.parse()?;
    let scheme = opts.database_url.scheme().to_owned();
    let migrator = match scheme.as_str() {
        "sqlite" => &SQLITE_MIGRATIONS,
        "postgres" | "postgresql" => &POSTGRES_MIGRATIONS,
        other => {
            return Err(sqlx::Error::Configuration(
                format!("unsupported database scheme {other:?}, use sqlite: or postgres://").into(),
            ));
        }
    };
    let pool = AnyPoolOptions::new().connect_with(opts).await?;
    if scheme == "sqlite" {
        // Persistent in the database file, so once per open is enough.
        sqlx::query("PRAGMA journal_mode = WAL")
            .execute(&pool)
            .await?;
    }
    migrator.run(&pool).await?;
    Ok(pool)
}

/// Percent-encodes everything but unreserved characters, so that drive letters, backslashes,
/// `?` or a leading `//` in the path survive the URL round trip unchanged.
fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
