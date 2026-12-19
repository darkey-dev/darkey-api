use darkey_api::{connect_db, open_db};

#[tokio::test]
async fn sqlite_paths_with_url_characters() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("my data?#%20");
    std::fs::create_dir(&sub).unwrap();
    let path = sub.join("darkey.db");
    let db = open_db(&path).await.unwrap();
    sqlx::query("INSERT INTO vault (id, header) VALUES (1, $1)")
        .bind("{}")
        .execute(&db)
        .await
        .unwrap();
    db.close().await;
    assert!(path.exists());

    let db = open_db(&path).await.unwrap();
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM vault")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(n, 1, "reopening keeps data and migrations are not re-run");
    let (mode,): (String,) = sqlx::query_as("PRAGMA journal_mode")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(mode, "wal");
}

#[tokio::test]
async fn unsupported_scheme_is_refused() {
    let err = connect_db("mysql://localhost/darkey").await.unwrap_err();
    assert!(err.to_string().contains("unsupported database scheme"));
}

/// Runs only with `DARKEY_TEST_POSTGRES_URL` set (CI does); `tests/api.rs` then also runs
/// every API test against Postgres.
#[tokio::test]
async fn postgres_migrations_are_idempotent() {
    let Some(url) = std::env::var("DARKEY_TEST_POSTGRES_URL")
        .ok()
        .filter(|u| !u.is_empty())
    else {
        eprintln!("DARKEY_TEST_POSTGRES_URL not set, skipping");
        return;
    };
    use sqlx::Connection;
    let schema = format!("t_{}", uuid::Uuid::new_v4().simple());
    let mut admin = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let sep = if url.contains('?') { '&' } else { '?' };
    let scoped = format!("{url}{sep}options[search_path]={schema}");
    connect_db(&scoped).await.unwrap().close().await;
    let db = connect_db(&scoped).await.unwrap();
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema()",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(n, 10, "nine tables plus _sqlx_migrations");
}
