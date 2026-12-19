use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use darkey_api::{AppState, connect_db, open_db, router};
use darkey_core::KdfParams;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

struct Api {
    app: Router,
    /// For tests that move the clock: deadlines are rewritten in the database.
    db: darkey_api::Db,
    _dir: tempfile::TempDir,
}

/// With `DARKEY_TEST_POSTGRES_URL` set, every test runs against Postgres, each in a fresh schema.
async fn test_db(dir: &std::path::Path) -> darkey_api::Db {
    let Some(url) = std::env::var("DARKEY_TEST_POSTGRES_URL")
        .ok()
        .filter(|u| !u.is_empty())
    else {
        return open_db(&dir.join("t.db")).await.unwrap();
    };
    use sqlx::Connection;
    let schema = format!("t_{}", uuid::Uuid::new_v4().simple());
    let mut admin = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let sep = if url.contains('?') { '&' } else { '?' };
    connect_db(&format!("{url}{sep}options[search_path]={schema}"))
        .await
        .unwrap()
}

impl Api {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = test_db(dir.path()).await;
        let app = router(AppState::new(db.clone(), KdfParams::INSECURE_FOR_TESTS));
        Self { app, db, _dir: dir }
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let (status, _, body) = self.call_from(None, method, uri, token, body).await;
        (status, body)
    }

    async fn call_from(
        &self,
        peer: Option<&str>,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Value,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        if let Some(p) = peer {
            req = req.extension(ConnectInfo(p.parse::<SocketAddr>().unwrap()));
        }
        let body = if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        };
        let res = self
            .app
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            headers,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

const PW: &str = "correct horse battery";

async fn setup() -> (Api, String, String, String) {
    let api = Api::new().await;
    let (s, init) = api
        .call("POST", "/v1/vault/init", None, json!({ "password": PW }))
        .await;
    assert_eq!(s, StatusCode::OK);
    let owner = init["token"].as_str().unwrap().to_owned();
    let phrase = init["recovery_phrase"].as_str().unwrap().to_owned();
    assert_eq!(phrase.split(' ').count(), 13);

    let (s, p) = api
        .call(
            "POST",
            "/v1/projects",
            Some(&owner),
            json!({ "name": "billing" }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let project = p["id"].as_str().unwrap().to_owned();
    let (s, _) = api
        .call(
            "PUT",
            &format!("/v1/projects/{project}/secrets/STRIPE_KEY"),
            Some(&owner),
            json!({ "value": "sk_live_abc" }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    (api, owner, project, phrase)
}

#[tokio::test]
async fn agent_gets_only_its_project() {
    let (api, owner, billing, _) = setup().await;
    let (_, other) = api
        .call(
            "POST",
            "/v1/projects",
            Some(&owner),
            json!({ "name": "other" }),
        )
        .await;
    let other = other["id"].as_str().unwrap();

    let (s, agent) = api
        .call(
            "POST",
            "/v1/agents",
            Some(&owner),
            json!({ "name": "claude", "projects": [billing] }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let token = agent["token"].as_str().unwrap();

    let (s, r) = api
        .call(
            "POST",
            "/v1/agent/resolve",
            Some(token),
            json!({ "project": billing }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["secrets"]["STRIPE_KEY"], "sk_live_abc");

    let (s, _) = api
        .call(
            "POST",
            "/v1/agent/resolve",
            Some(token),
            json!({ "project": other }),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Agent tokens never work on owner routes.
    let (s, _) = api
        .call(
            "GET",
            &format!("/v1/projects/{billing}/secrets/STRIPE_KEY"),
            Some(token),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn revoked_and_expired_agents_are_refused() {
    let (api, owner, billing, _) = setup().await;
    let (_, a) = api
        .call(
            "POST",
            "/v1/agents",
            Some(&owner),
            json!({ "name": "a", "projects": [billing] }),
        )
        .await;
    let (s, _) = api
        .call(
            "DELETE",
            &format!("/v1/agents/{}", a["id"].as_str().unwrap()),
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api
        .call(
            "POST",
            "/v1/agent/resolve",
            a["token"].as_str(),
            json!({ "project": billing }),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, _) = api
        .call(
            "POST",
            "/v1/agents",
            Some(&owner),
            json!({ "name": "b", "projects": [billing], "ttl_secs": 0 }),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn lock_unlock_with_password_and_recovery_phrase() {
    let (api, owner, billing, phrase) = setup().await;
    let (_, a) = api
        .call(
            "POST",
            "/v1/agents",
            Some(&owner),
            json!({ "name": "a", "projects": [billing] }),
        )
        .await;
    let agent = a["token"].as_str().unwrap();

    api.call("POST", "/v1/vault/lock", Some(&owner), Value::Null)
        .await;
    let (s, _) = api
        .call(
            "POST",
            "/v1/agent/resolve",
            Some(agent),
            json!({ "project": billing }),
        )
        .await;
    assert_eq!(s, StatusCode::LOCKED);
    let (s, _) = api
        .call("GET", "/v1/projects", Some(&owner), Value::Null)
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "lock ends owner sessions");

    let (s, _) = api
        .call(
            "POST",
            "/v1/vault/unlock",
            None,
            json!({ "password": "wrong password!" }),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, u) = api
        .call(
            "POST",
            "/v1/vault/unlock",
            None,
            json!({ "recovery_phrase": phrase }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = api
        .call(
            "GET",
            &format!("/v1/projects/{billing}/secrets/STRIPE_KEY"),
            u["token"].as_str(),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["value"], "sk_live_abc");
}

#[tokio::test]
async fn rotation_keeps_values() {
    let (api, owner, billing, _) = setup().await;
    let (s, _) = api
        .call(
            "POST",
            &format!("/v1/projects/{billing}/rotate"),
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = api
        .call(
            "GET",
            &format!("/v1/projects/{billing}/secrets/STRIPE_KEY"),
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(v["value"], "sk_live_abc");
}

#[tokio::test]
async fn audit_records_access_without_values() {
    let (api, owner, billing, _) = setup().await;
    let (_, a) = api
        .call(
            "POST",
            "/v1/agents",
            Some(&owner),
            json!({ "name": "a", "projects": [billing] }),
        )
        .await;
    api.call(
        "POST",
        "/v1/agent/resolve",
        a["token"].as_str(),
        json!({ "project": billing }),
    )
    .await;

    let (s, log) = api
        .call("GET", "/v1/audit", Some(&owner), Value::Null)
        .await;
    assert_eq!(s, StatusCode::OK);
    let text = log.to_string();
    assert!(text.contains("secret.resolve"));
    assert!(!text.contains("sk_live_abc"));
}

#[tokio::test]
async fn input_validation() {
    let api = Api::new().await;
    let (s, _) = api
        .call(
            "POST",
            "/v1/vault/init",
            None,
            json!({ "password": "short" }),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (api, owner, billing, _) = setup().await;
    let (s, _) = api
        .call("POST", "/v1/vault/init", None, json!({ "password": PW }))
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = api
        .call(
            "PUT",
            &format!("/v1/projects/{billing}/secrets/bad-name"),
            Some(&owner),
            json!({ "value": "x" }),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = api
        .call(
            "POST",
            "/v1/projects",
            Some(&owner),
            json!({ "name": "billing" }),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
}

#[tokio::test]
async fn init_with_username_is_shown_in_status() {
    let api = Api::new().await;
    let (s, st) = api.call("GET", "/v1/vault", None, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        st,
        json!({ "initialized": false, "unlocked": false, "username": null })
    );
    let (s, init) = api
        .call(
            "POST",
            "/v1/vault/init",
            None,
            json!({ "password": PW, "username": "  Ada Lovelace  " }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let owner = init["token"].as_str().unwrap().to_owned();
    let (_, st) = api.call("GET", "/v1/vault", None, Value::Null).await;
    assert_eq!(
        st,
        json!({ "initialized": true, "unlocked": true, "username": "Ada Lovelace" })
    );
    api.call("POST", "/v1/vault/lock", Some(&owner), Value::Null)
        .await;
    let (_, st) = api.call("GET", "/v1/vault", None, Value::Null).await;
    assert_eq!(st["unlocked"], false);
    assert_eq!(st["username"], "Ada Lovelace", "readable while locked");
}

#[tokio::test]
async fn init_without_username_still_works() {
    let (api, _, _, _) = setup().await;
    let (_, st) = api.call("GET", "/v1/vault", None, Value::Null).await;
    assert_eq!(
        st,
        json!({ "initialized": true, "unlocked": true, "username": null })
    );
}

#[tokio::test]
async fn username_validation() {
    let api = Api::new().await;
    let max = "é".repeat(64);
    for bad in [
        json!(""),
        json!("   "),
        json!("a\u{7}b"),
        json!("line\nbreak"),
        json!(format!("{max}x")),
    ] {
        let (s, _) = api
            .call(
                "POST",
                "/v1/vault/init",
                None,
                json!({ "password": PW, "username": bad }),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (_, st) = api.call("GET", "/v1/vault", None, Value::Null).await;
    assert_eq!(st["initialized"], false, "nothing was created");
    let (s, _) = api
        .call(
            "POST",
            "/v1/vault/init",
            None,
            json!({ "password": PW, "username": max }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "64 characters is accepted");
    let (_, st) = api.call("GET", "/v1/vault", None, Value::Null).await;
    assert_eq!(st["username"], max);
}

#[tokio::test]
async fn unlock_attempts_are_rate_limited_per_client() {
    let (api, owner, _, _) = setup().await;
    api.call("POST", "/v1/vault/lock", Some(&owner), Value::Null)
        .await;
    let attacker = Some("203.0.113.7:4000");
    let wrong = json!({ "password": "wrong password!" });
    for _ in 0..6 {
        let (s, _, _) = api
            .call_from(attacker, "POST", "/v1/vault/unlock", None, wrong.clone())
            .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, h, body) = api
        .call_from(attacker, "POST", "/v1/vault/unlock", None, wrong.clone())
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = h["retry-after"].to_str().unwrap().parse().unwrap();
    assert!(retry >= 1);
    assert_eq!(body["retry_after"], retry);

    let (s, _, _) = api
        .call_from(
            attacker,
            "POST",
            "/v1/vault/unlock",
            None,
            json!({ "password": PW }),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "blocked even with the right password"
    );

    let (s, _, u) = api
        .call_from(
            Some("198.51.100.1:5000"),
            "POST",
            "/v1/vault/unlock",
            None,
            json!({ "password": PW }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "other clients are not blocked");

    let (_, log) = api
        .call("GET", "/v1/audit", u["token"].as_str(), Value::Null)
        .await;
    let failed = log
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "vault.unlock.password" && e["allowed"] == false)
        .count();
    assert_eq!(
        failed, 6,
        "failures are audited, throttled requests are not"
    );
}

#[tokio::test]
async fn init_attempts_are_rate_limited() {
    let api = Api::new().await;
    let peer = Some("[2001:db8::1]:4000");
    for _ in 0..6 {
        let (s, _, _) = api
            .call_from(
                peer,
                "POST",
                "/v1/vault/init",
                None,
                json!({ "password": "short" }),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    // Same /64, different address.
    let (s, h, _) = api
        .call_from(
            Some("[2001:db8::2]:4000"),
            "POST",
            "/v1/vault/init",
            None,
            json!({ "password": PW }),
        )
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert!(h.contains_key("retry-after"));
}

#[tokio::test]
async fn openapi_is_served() {
    let api = Api::new().await;
    let res = api
        .app
        .clone()
        .oneshot(
            Request::get("/v1/openapi.yaml")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "application/yaml");
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes, darkey_api::OPENAPI_YAML.as_bytes());
}

// ---- File secrets ----

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

const P8: &str = "-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg\n-----END PRIVATE KEY-----\n";

async fn put_file(api: &Api, owner: &str, project: &str, name: &str, body: Value) -> StatusCode {
    api.call(
        "PUT",
        &format!("/v1/projects/{project}/secrets/{name}"),
        Some(owner),
        body,
    )
    .await
    .0
}

async fn agent_for(api: &Api, owner: &str, projects: &[&str]) -> (String, String) {
    let (s, a) = api
        .call(
            "POST",
            "/v1/agents",
            Some(owner),
            json!({ "name": "claude", "projects": projects }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    (
        a["id"].as_str().unwrap().to_owned(),
        a["token"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn file_secret_upload_list_reveal_resolve() {
    let (api, owner, billing, _) = setup().await;
    let binary: Vec<u8> = (0..=255u8).cycle().take(3000).collect();
    let s = put_file(
        &api,
        &owner,
        &billing,
        "APPLE_KEY",
        json!({ "kind": "file", "filename": "AuthKey_ABC123.p8", "content_b64": b64(P8.as_bytes()) }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let s = put_file(
        &api,
        &owner,
        &billing,
        "APPLE_P12",
        json!({ "kind": "file", "filename": "cert.p12", "content_b64": b64(&binary) }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    let (s, list) = api
        .call(
            "GET",
            &format!("/v1/projects/{billing}/secrets"),
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(list[0]["name"], "APPLE_KEY");
    assert_eq!(list[0]["kind"], "file");
    assert_eq!(list[0]["filename"], "AuthKey_ABC123.p8");
    assert_eq!(list[0]["size"], P8.len());
    assert_eq!(list[1]["size"], 3000);
    assert_eq!(list[2]["name"], "STRIPE_KEY");
    assert_eq!(list[2]["kind"], "text");
    assert_eq!(list[2]["filename"], Value::Null);
    assert_eq!(list[2]["size"], Value::Null);
    assert!(!Value::Array(list.clone()).to_string().contains("BEGIN"));

    let (s, v) = api
        .call(
            "GET",
            &format!("/v1/projects/{billing}/secrets/APPLE_KEY"),
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        v,
        json!({ "name": "APPLE_KEY", "kind": "file", "filename": "AuthKey_ABC123.p8", "content_b64": b64(P8.as_bytes()) })
    );
    let (_, v) = api
        .call(
            "GET",
            &format!("/v1/projects/{billing}/secrets/STRIPE_KEY"),
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(
        v,
        json!({ "name": "STRIPE_KEY", "kind": "text", "value": "sk_live_abc" })
    );

    let (_, token) = agent_for(&api, &owner, &[&billing]).await;
    let (s, r) = api
        .call(
            "POST",
            "/v1/agent/resolve",
            Some(&token),
            json!({ "project": billing }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["secrets"], json!({ "STRIPE_KEY": "sk_live_abc" }));
    assert_eq!(
        r["files"]["APPLE_KEY"],
        json!({ "filename": "AuthKey_ABC123.p8", "content_b64": b64(P8.as_bytes()) })
    );
    assert_eq!(r["files"]["APPLE_P12"]["content_b64"], b64(&binary));

    let (_, r) = api
        .call(
            "POST",
            "/v1/agent/resolve",
            Some(&token),
            json!({ "project": billing, "names": ["STRIPE_KEY"] }),
        )
        .await;
    assert_eq!(r["files"], json!({}), "files is always present");

    // Replacing a file by text clears the file columns.
    put_file(
        &api,
        &owner,
        &billing,
        "APPLE_P12",
        json!({ "value": "plain" }),
    )
    .await;
    let (_, list) = api
        .call(
            "GET",
            &format!("/v1/projects/{billing}/secrets"),
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(list[1]["kind"], "text");
    assert_eq!(list[1]["filename"], Value::Null);
    assert_eq!(list[1]["size"], Value::Null);

    let (_, log) = api
        .call("GET", "/v1/audit", Some(&owner), Value::Null)
        .await;
    let text = log.to_string();
    assert!(!text.contains("BEGIN") && !text.contains(&b64(P8.as_bytes())));
}

#[tokio::test]
async fn file_secret_limits_and_validation() {
    let (api, owner, billing, _) = setup().await;
    let max = vec![7u8; 1024 * 1024];
    let s = put_file(
        &api,
        &owner,
        &billing,
        "BIG",
        json!({ "kind": "file", "filename": "big.bin", "content_b64": b64(&max) }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "1 MiB is accepted");
    let (s, body) = api
        .call(
            "PUT",
            &format!("/v1/projects/{billing}/secrets/BIG"),
            Some(&owner),
            json!({ "kind": "file", "filename": "big.bin", "content_b64": b64(&[max.as_slice(), &[1]].concat()) }),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "1 MiB + 1 byte");
    assert!(body["error"].as_str().unwrap().contains("too large"));
    let s = put_file(
        &api,
        &owner,
        &billing,
        "BIG",
        json!({ "kind": "file", "filename": "big.bin", "content_b64": b64(&vec![0u8; 2 * 1024 * 1024]) }),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "2 MiB still gets a JSON 400");

    for bad in [
        json!(""),
        json!("a/b.p8"),
        json!("a\\b.p8"),
        json!("a\u{0}b"),
        json!("a\nb"),
        json!("."),
        json!(".."),
        json!("x".repeat(256)),
    ] {
        let s = put_file(
            &api,
            &owner,
            &billing,
            "F",
            json!({ "kind": "file", "filename": bad, "content_b64": b64(b"x") }),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let s = put_file(
        &api,
        &owner,
        &billing,
        "F",
        json!({ "kind": "file", "filename": "é".repeat(255), "content_b64": b64(b"x") }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "255 characters is accepted");

    for bad in [
        json!({ "kind": "file", "filename": "a.p8", "content_b64": "not base64!" }),
        json!({ "kind": "file", "filename": "a.p8", "content_b64": "eA" }),
        json!({ "kind": "file", "filename": "a.p8" }),
        json!({ "kind": "file", "content_b64": "eA==" }),
        json!({ "kind": "folder", "value": "x" }),
        json!({ "kind": "text" }),
    ] {
        let s = put_file(&api, &owner, &billing, "G", bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn rotation_keeps_file_secrets() {
    let (api, owner, billing, _) = setup().await;
    put_file(
        &api,
        &owner,
        &billing,
        "APPLE_KEY",
        json!({ "kind": "file", "filename": "AuthKey.p8", "content_b64": b64(P8.as_bytes()) }),
    )
    .await;
    let (s, _) = api
        .call(
            "POST",
            &format!("/v1/projects/{billing}/rotate"),
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = api
        .call(
            "GET",
            &format!("/v1/projects/{billing}/secrets/APPLE_KEY"),
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(v["content_b64"], b64(P8.as_bytes()));
    assert_eq!(v["filename"], "AuthKey.p8");
    let (_, token) = agent_for(&api, &owner, &[&billing]).await;
    let (_, r) = api
        .call(
            "POST",
            "/v1/agent/resolve",
            Some(&token),
            json!({ "project": billing }),
        )
        .await;
    assert_eq!(r["files"]["APPLE_KEY"]["content_b64"], b64(P8.as_bytes()));
}

// ---- Access requests ----

/// An owner, a `billing` project with STRIPE_KEY, an `other` project with OTHER_KEY and
/// OTHER_TWO, and an agent scoped to `billing` only.
async fn access_setup() -> (Api, String, String, String, String, String) {
    let (api, owner, billing, _) = setup().await;
    let (_, other) = api
        .call(
            "POST",
            "/v1/projects",
            Some(&owner),
            json!({ "name": "other" }),
        )
        .await;
    let other = other["id"].as_str().unwrap().to_owned();
    for (name, value) in [("OTHER_KEY", "o_secret"), ("OTHER_TWO", "o_two")] {
        put_file(&api, &owner, &other, name, json!({ "value": value })).await;
    }
    let (agent_id, token) = agent_for(&api, &owner, &[&billing]).await;
    (api, owner, billing, other, agent_id, token)
}

async fn request_access(api: &Api, token: &str, body: Value) -> (StatusCode, Value) {
    api.call("POST", "/v1/agent/access-requests", Some(token), body)
        .await
}

async fn decide(api: &Api, owner: &str, id: &str, verb: &str) -> StatusCode {
    api.call(
        "POST",
        &format!("/v1/access-requests/{id}/{verb}"),
        Some(owner),
        Value::Null,
    )
    .await
    .0
}

async fn approve_with(api: &Api, owner: &str, id: &str, body: Value) -> (StatusCode, Value) {
    api.call(
        "POST",
        &format!("/v1/access-requests/{id}/approve"),
        Some(owner),
        body,
    )
    .await
}

async fn granted_until(api: &Api, token: &str, id: &str) -> Value {
    api.call(
        "GET",
        &format!("/v1/agent/access-requests/{id}"),
        Some(token),
        Value::Null,
    )
    .await
    .1["granted_until"]
        .clone()
}

async fn resolve(api: &Api, token: &str, body: Value) -> (StatusCode, Value) {
    api.call("POST", "/v1/agent/resolve", Some(token), body)
        .await
}

#[tokio::test]
async fn access_request_approve_grants_one_secret_for_a_time() {
    let (api, owner, billing, other, agent_id, token) = access_setup().await;

    let (s, me) = api
        .call("GET", "/v1/agent/me", Some(&token), Value::Null)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        me,
        json!({ "id": agent_id, "name": "claude", "permissions": [], "projects": [{ "id": billing, "name": "billing", "expires_at": null }], "secrets": [] })
    );

    let (s, _) = resolve(&api, &token, json!({ "project": other })).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, created) = request_access(
        &api,
        &token,
        json!({ "project": "other", "secret": "OTHER_KEY", "reason": "  Deploy the app:\n\tneeds OTHER_KEY  ", "ttl_secs": 120 }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(created["status"], "pending");
    let id = created["id"].as_str().unwrap().to_owned();
    let expires_at = created["expires_at"].as_i64().unwrap();
    assert_eq!(created.as_object().unwrap().len(), 3);

    let (s, pending) = api
        .call(
            "GET",
            "/v1/access-requests?status=pending",
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let pending = pending.as_array().unwrap();
    assert_eq!(pending.len(), 1);
    let p = &pending[0];
    assert_eq!(p["id"], id.as_str());
    assert_eq!(p["agent_id"], agent_id.as_str());
    assert_eq!(p["agent_name"], "claude");
    assert_eq!(p["project_id"], other.as_str());
    assert_eq!(p["project_name"], "other");
    assert_eq!(p["secret_name"], "OTHER_KEY");
    assert_eq!(p["reason"], "Deploy the app:\n\tneeds OTHER_KEY");
    assert_eq!(p["ttl_secs"], 120);
    assert_eq!(p["status"], "pending");
    assert_eq!(p["expires_at"], expires_at);
    assert_eq!(
        p["expires_at"].as_i64().unwrap() - p["created_at"].as_i64().unwrap(),
        600
    );

    // Agent tokens cannot decide.
    let (s, _) = api
        .call(
            "POST",
            &format!("/v1/access-requests/{id}/approve"),
            Some(&token),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (_, v) = api
        .call(
            "GET",
            &format!("/v1/agent/access-requests/{id}"),
            Some(&token),
            Value::Null,
        )
        .await;
    assert_eq!(
        v,
        json!({ "id": id, "status": "pending", "project_id": other, "secret": "OTHER_KEY", "granted_until": null })
    );

    assert_eq!(decide(&api, &owner, &id, "approve").await, StatusCode::OK);
    assert_eq!(
        decide(&api, &owner, &id, "approve").await,
        StatusCode::CONFLICT,
        "already approved"
    );
    assert_eq!(
        decide(&api, &owner, &id, "deny").await,
        StatusCode::CONFLICT
    );

    let (_, v) = api
        .call(
            "GET",
            &format!("/v1/agent/access-requests/{id}"),
            Some(&token),
            Value::Null,
        )
        .await;
    assert_eq!(v["status"], "approved");
    assert_eq!(v["secret"], "OTHER_KEY");
    let until = v["granted_until"].as_i64().unwrap();
    let t = darkey_api::util::now();
    assert!((t + 115..=t + 120).contains(&until), "{until} vs {t}");

    // That secret only: the rest of the project stays closed.
    let (s, r) = resolve(&api, &token, json!({ "project": other })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        r,
        json!({ "secrets": { "OTHER_KEY": "o_secret" }, "files": {} })
    );
    let (s, r) = resolve(
        &api,
        &token,
        json!({ "project": other, "names": ["OTHER_TWO"] }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r, json!({ "secrets": {}, "files": {} }));
    let (_, r) = resolve(
        &api,
        &token,
        json!({ "project": other, "names": ["OTHER_KEY", "OTHER_TWO"] }),
    )
    .await;
    assert_eq!(r["secrets"], json!({ "OTHER_KEY": "o_secret" }));
    assert!(!r.to_string().contains("o_two"));

    let (_, me) = api
        .call("GET", "/v1/agent/me", Some(&token), Value::Null)
        .await;
    assert_eq!(
        me["projects"].as_array().unwrap().len(),
        1,
        "no new project"
    );
    assert_eq!(
        me["secrets"],
        json!([{ "project_id": other, "project_name": "other", "name": "OTHER_KEY", "expires_at": until }])
    );
    let (_, agents) = api
        .call("GET", "/v1/agents", Some(&owner), Value::Null)
        .await;
    assert_eq!(agents[0]["projects"], json!([billing]));
    assert_eq!(
        agents[0]["grants"],
        json!([{ "project_id": billing, "expires_at": null }])
    );
    assert_eq!(
        agents[0]["secret_grants"],
        json!([{ "project_id": other, "secret_name": "OTHER_KEY", "expires_at": until }])
    );

    // Valid access to that secret: asking again is a conflict; another secret can be asked for.
    let (s, _) = request_access(
        &api,
        &token,
        json!({ "project": other, "secret": "OTHER_KEY", "reason": "again" }),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = request_access(
        &api,
        &token,
        json!({ "project": other, "secret": "OTHER_TWO", "reason": "next" }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);

    // The grant runs out.
    sqlx::query("UPDATE agent_secret_grants SET expires_at = $1 WHERE project_id = $2")
        .bind(darkey_api::util::now() - 1)
        .bind(&other)
        .execute(&api.db)
        .await
        .unwrap();
    let (s, _) = resolve(&api, &token, json!({ "project": other })).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "expired grant no longer resolves");
    let (_, me) = api
        .call("GET", "/v1/agent/me", Some(&token), Value::Null)
        .await;
    assert_eq!(me["secrets"], json!([]));
    let (_, agents) = api
        .call("GET", "/v1/agents", Some(&owner), Value::Null)
        .await;
    assert_eq!(agents[0]["secret_grants"], json!([]));

    // And it can be renewed.
    let (s, _) = request_access(
        &api,
        &token,
        json!({ "project": other, "secret": "OTHER_KEY", "reason": "renew" }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);

    let (_, log) = api
        .call("GET", "/v1/audit", Some(&owner), Value::Null)
        .await;
    let log = log.as_array().unwrap();
    assert!(
        log.iter()
            .any(|e| e["action"] == "access.request" && e["secret_name"] == "OTHER_KEY")
    );
    assert!(
        log.iter()
            .any(|e| e["action"] == "access.approve" && e["secret_name"] == "OTHER_KEY")
    );
    assert!(log.iter().any(|e| e["action"] == "secret.resolve"
        && e["secret_name"] == "OTHER_TWO"
        && e["allowed"] == false));
    let log = Value::Array(log.clone()).to_string();
    assert!(!log.contains("o_secret") && !log.contains("o_two"));
}

#[tokio::test]
async fn secret_grants_extend_and_go_with_the_secret() {
    let (api, owner, _, other, _, token) = access_setup().await;
    let ask = |ttl: i64| json!({ "project": other, "secret": "OTHER_KEY", "reason": "x", "ttl_secs": ttl });
    let (_, c) = request_access(&api, &token, ask(7200)).await;
    let first = c["id"].as_str().unwrap().to_owned();
    assert_eq!(
        decide(&api, &owner, &first, "approve").await,
        StatusCode::OK
    );
    // A later, shorter approval does not shorten a grant: let it lapse so that a new request is
    // allowed, then push it past what the new one would give.
    sqlx::query("UPDATE agent_secret_grants SET expires_at = $1")
        .bind(darkey_api::util::now() - 1)
        .execute(&api.db)
        .await
        .unwrap();
    let (s, c) = request_access(&api, &token, ask(60)).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let second = c["id"].as_str().unwrap().to_owned();
    let far = darkey_api::util::now() + 5000;
    sqlx::query("UPDATE agent_secret_grants SET expires_at = $1")
        .bind(far)
        .execute(&api.db)
        .await
        .unwrap();
    assert_eq!(
        decide(&api, &owner, &second, "approve").await,
        StatusCode::OK
    );
    let (_, v) = api
        .call(
            "GET",
            &format!("/v1/agent/access-requests/{second}"),
            Some(&token),
            Value::Null,
        )
        .await;
    assert_eq!(v["granted_until"], far);

    // A pending request for OTHER_TWO, then OTHER_KEY and OTHER_TWO are deleted.
    let (_, c) = request_access(
        &api,
        &token,
        json!({ "project": other, "secret": "OTHER_TWO", "reason": "x" }),
    )
    .await;
    let pending = c["id"].as_str().unwrap().to_owned();
    for name in ["OTHER_KEY", "OTHER_TWO"] {
        let (s, _) = api
            .call(
                "DELETE",
                &format!("/v1/projects/{other}/secrets/{name}"),
                Some(&owner),
                Value::Null,
            )
            .await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, _) = resolve(&api, &token, json!({ "project": other })).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "the grant went with the secret");
    let (_, me) = api
        .call("GET", "/v1/agent/me", Some(&token), Value::Null)
        .await;
    assert_eq!(me["secrets"], json!([]));
    assert_eq!(
        decide(&api, &owner, &pending, "approve").await,
        StatusCode::CONFLICT
    );
    let (_, v) = api
        .call(
            "GET",
            &format!("/v1/agent/access-requests/{pending}"),
            Some(&token),
            Value::Null,
        )
        .await;
    assert_eq!(v["status"], "expired");

    // Re-created with the same name: no grant comes back.
    put_file(&api, &owner, &other, "OTHER_KEY", json!({ "value": "new" })).await;
    let (s, _) = resolve(&api, &token, json!({ "project": other })).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Deleting the project removes its grants too.
    let (_, c) = request_access(
        &api,
        &token,
        json!({ "project": other, "secret": "OTHER_KEY", "reason": "x" }),
    )
    .await;
    let id = c["id"].as_str().unwrap().to_owned();
    assert_eq!(decide(&api, &owner, &id, "approve").await, StatusCode::OK);
    let (s, _) = api
        .call(
            "DELETE",
            &format!("/v1/projects/{other}"),
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM agent_secret_grants")
        .fetch_one(&api.db)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn whole_project_request_grants_the_project_for_a_time() {
    let (api, owner, _, other, agent_id, token) = access_setup().await;
    let (s, c) = request_access(
        &api,
        &token,
        json!({ "project": "other", "secret": null, "reason": "set up CI", "ttl_secs": 7200 }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let id = c["id"].as_str().unwrap().to_owned();
    let (s, _) = request_access(&api, &token, json!({ "project": other, "reason": "again" })).await;
    assert_eq!(s, StatusCode::CONFLICT, "one pending request per project");
    let (s, _) = request_access(
        &api,
        &token,
        json!({ "project": other, "secret": "OTHER_KEY", "reason": "a key" }),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::ACCEPTED,
        "a key request is a different request"
    );

    let (_, pending) = api
        .call(
            "GET",
            "/v1/access-requests?status=pending",
            Some(&owner),
            Value::Null,
        )
        .await;
    let p = pending
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id.as_str())
        .unwrap();
    assert_eq!(p["secret_name"], Value::Null);
    assert_eq!(p["ttl_secs"], 7200);
    assert_eq!(p["granted_ttl_secs"], Value::Null);
    let (_, v) = api
        .call(
            "GET",
            &format!("/v1/agent/access-requests/{id}"),
            Some(&token),
            Value::Null,
        )
        .await;
    assert_eq!(
        v,
        json!({ "id": id, "status": "pending", "project_id": other, "secret": null, "granted_until": null })
    );

    // Without a body, the agent's suggestion is granted.
    let (s, a) = approve_with(&api, &owner, &id, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    let t = darkey_api::util::now();
    let until = a["granted_until"].as_i64().unwrap();
    assert!((t + 7195..=t + 7200).contains(&until), "{until} vs {t}");
    assert_eq!(
        a,
        json!({ "id": id, "status": "approved", "granted_ttl_secs": 7200, "granted_until": until })
    );
    assert_eq!(granted_until(&api, &token, &id).await, until);

    // Every secret of the project, files included.
    let (s, r) = resolve(&api, &token, json!({ "project": other })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        r,
        json!({ "secrets": { "OTHER_KEY": "o_secret", "OTHER_TWO": "o_two" }, "files": {} })
    );
    let (_, me) = api
        .call("GET", "/v1/agent/me", Some(&token), Value::Null)
        .await;
    assert_eq!(
        me["projects"][1],
        json!({ "id": other, "name": "other", "expires_at": until })
    );
    let (_, agents) = api
        .call("GET", "/v1/agents", Some(&owner), Value::Null)
        .await;
    assert!(
        agents[0]["grants"]
            .as_array()
            .unwrap()
            .contains(&json!({ "project_id": other, "expires_at": until }))
    );
    let (s, _) = request_access(&api, &token, json!({ "project": other, "reason": "more" })).await;
    assert_eq!(s, StatusCode::CONFLICT, "already has the whole project");

    let (g,): (Option<i64>,) =
        sqlx::query_as("SELECT granted_ttl_secs FROM access_requests WHERE id = $1")
            .bind(&id)
            .fetch_one(&api.db)
            .await
            .unwrap();
    assert_eq!(g, Some(7200));

    // It runs out.
    sqlx::query("UPDATE agent_projects SET expires_at = $1 WHERE project_id = $2")
        .bind(darkey_api::util::now() - 1)
        .bind(&other)
        .execute(&api.db)
        .await
        .unwrap();
    let (s, _) = resolve(&api, &token, json!({ "project": other })).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "expired project grant no longer resolves"
    );
    let (_, agents) = api
        .call("GET", "/v1/agents", Some(&owner), Value::Null)
        .await;
    assert_eq!(
        agents[0]["grants"].as_array().unwrap().len(),
        1,
        "expired project grant hidden"
    );

    let (_, log) = api
        .call("GET", "/v1/audit", Some(&owner), Value::Null)
        .await;
    assert!(
        log.as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "access.approve"
                && e["project_id"] == other.as_str()
                && e["secret_name"] == Value::Null
                && e["detail"] == "ttl_secs=7200")
    );
    let _ = agent_id;
}

#[tokio::test]
async fn owner_chooses_the_duration() {
    let (api, owner, billing, other, agent_id, token) = access_setup().await;
    let (_, c) = request_access(
        &api,
        &token,
        json!({ "project": other, "reason": "x", "ttl_secs": 60 }),
    )
    .await;
    let id = c["id"].as_str().unwrap().to_owned();
    for (body, want) in [
        (json!({ "ttl_secs": 3599 }), StatusCode::BAD_REQUEST),
        (json!({ "ttl_secs": 7_776_001 }), StatusCode::BAD_REQUEST),
        (json!({ "ttl_secs": "1h" }), StatusCode::BAD_REQUEST),
        (json!({ "duration": 3600 }), StatusCode::BAD_REQUEST),
    ] {
        let (s, _) = approve_with(&api, &owner, &id, body.clone()).await;
        assert_eq!(s, want, "{body}");
    }
    let (_, pending) = api
        .call(
            "GET",
            "/v1/access-requests?status=pending",
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(pending.as_array().unwrap().len(), 1, "still pending");

    // 90 days, the maximum, although the agent suggested a minute.
    let (s, a) = approve_with(&api, &owner, &id, json!({ "ttl_secs": 7_776_000 })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(a["granted_ttl_secs"], 7_776_000);
    let t = darkey_api::util::now();
    let until = a["granted_until"].as_i64().unwrap();
    assert!((t + 7_775_995..=t + 7_776_000).contains(&until));
    assert_eq!(granted_until(&api, &token, &id).await, until);
    let (_, approved) = api
        .call(
            "GET",
            "/v1/access-requests?status=approved",
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(approved[0]["ttl_secs"], 60);
    assert_eq!(approved[0]["granted_ttl_secs"], 7_776_000);

    // A key request: the owner's duration applies to the key alone.
    let (_, c) = request_access(
        &api,
        &token,
        json!({ "project": billing, "secret": "STRIPE_KEY", "reason": "x" }),
    )
    .await;
    assert!(c["id"].is_null(), "billing is already open");
    let (_, p3) = api
        .call(
            "POST",
            "/v1/projects",
            Some(&owner),
            json!({ "name": "p3" }),
        )
        .await;
    let p3 = p3["id"].as_str().unwrap().to_owned();
    put_file(&api, &owner, &p3, "K", json!({ "value": "v" })).await;
    put_file(&api, &owner, &p3, "L", json!({ "value": "w" })).await;
    let (_, c) = request_access(
        &api,
        &token,
        json!({ "project": p3, "secret": "K", "reason": "x", "ttl_secs": 600 }),
    )
    .await;
    let key = c["id"].as_str().unwrap().to_owned();
    let (s, a) = approve_with(&api, &owner, &key, json!({ "ttl_secs": 28_800 })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(a["granted_ttl_secs"], 28_800);
    let until = a["granted_until"].as_i64().unwrap();
    let (_, r) = resolve(&api, &token, json!({ "project": p3 })).await;
    assert_eq!(r["secrets"], json!({ "K": "v" }), "the key only");
    let (_, me) = api
        .call("GET", "/v1/agent/me", Some(&token), Value::Null)
        .await;
    assert_eq!(me["secrets"][0]["expires_at"], until);

    // A permanent project scope is never shortened by an approval.
    let (_, c) = request_access(&api, &token, json!({ "project": p3, "reason": "x" })).await;
    let whole = c["id"].as_str().unwrap().to_owned();
    sqlx::query("INSERT INTO agent_projects (agent_id, project_id) VALUES ($1, $2)")
        .bind(&agent_id)
        .bind(&p3)
        .execute(&api.db)
        .await
        .unwrap();
    let (s, a) = approve_with(&api, &owner, &whole, json!({ "ttl_secs": 3600 })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(a["granted_until"], Value::Null, "permanent stays permanent");
    let (_, me) = api
        .call("GET", "/v1/agent/me", Some(&token), Value::Null)
        .await;
    assert!(
        me["projects"]
            .as_array()
            .unwrap()
            .contains(&json!({ "id": p3, "name": "p3", "expires_at": null }))
    );
}

#[tokio::test]
async fn access_request_deny_and_expiry() {
    let (api, owner, _, other, _, token) = access_setup().await;
    let ask = json!({ "project": other, "secret": "OTHER_KEY", "reason": "please" });
    let (_, created) = request_access(&api, &token, ask.clone()).await;
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(decide(&api, &owner, &id, "deny").await, StatusCode::OK);
    let (_, v) = api
        .call(
            "GET",
            &format!("/v1/agent/access-requests/{id}"),
            Some(&token),
            Value::Null,
        )
        .await;
    assert_eq!(v["status"], "denied");
    assert_eq!(v["granted_until"], Value::Null);
    assert_eq!(
        decide(&api, &owner, &id, "approve").await,
        StatusCode::CONFLICT,
        "denied cannot be approved"
    );
    let (s, _) = resolve(&api, &token, json!({ "project": other })).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (_, denied) = api
        .call(
            "GET",
            "/v1/access-requests?status=denied",
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(denied.as_array().unwrap().len(), 1);

    // Expiry: the owner did not answer within 600 s.
    let (_, created) = request_access(&api, &token, ask).await;
    let id = created["id"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE access_requests SET expires_at = $1 WHERE id = $2")
        .bind(darkey_api::util::now() - 1)
        .bind(&id)
        .execute(&api.db)
        .await
        .unwrap();
    let (_, v) = api
        .call(
            "GET",
            &format!("/v1/agent/access-requests/{id}"),
            Some(&token),
            Value::Null,
        )
        .await;
    assert_eq!(v["status"], "expired");
    let (_, pending) = api
        .call(
            "GET",
            "/v1/access-requests?status=pending",
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(pending, json!([]));
    assert_eq!(
        decide(&api, &owner, &id, "approve").await,
        StatusCode::CONFLICT,
        "expired cannot be approved"
    );
    let (s, _) = resolve(&api, &token, json!({ "project": other })).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (_, log) = api
        .call("GET", "/v1/audit", Some(&owner), Value::Null)
        .await;
    assert!(log.to_string().contains("access.deny"));
    assert_eq!(
        decide(&api, &owner, "nope", "approve").await,
        StatusCode::NOT_FOUND
    );
    let (s, _) = api
        .call(
            "GET",
            "/v1/access-requests?status=weird",
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn access_request_validation_and_limits() {
    let (api, owner, billing, other, _, token) = access_setup().await;
    let ok_reason = "r".repeat(500);
    for (body, want) in [
        (
            json!({ "project": billing, "secret": "STRIPE_KEY", "reason": "x" }),
            StatusCode::CONFLICT,
        ),
        (
            json!({ "project": "nope", "secret": "OTHER_KEY", "reason": "x" }),
            StatusCode::NOT_FOUND,
        ),
        (
            json!({ "project": other, "secret": "NOPE", "reason": "x" }),
            StatusCode::NOT_FOUND,
        ),
        (
            json!({ "project": other, "secret": "STRIPE_KEY", "reason": "x" }),
            StatusCode::NOT_FOUND,
        ),
        (
            json!({ "project": other, "secret": "OTHER_KEY", "reason": "   " }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "project": other, "secret": "OTHER_KEY", "reason": format!("{ok_reason}x") }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "project": other, "secret": "OTHER_KEY", "reason": "a\u{7}b" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "project": other, "secret": "OTHER_KEY", "reason": "a\rb" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "project": other, "secret": "OTHER_KEY", "reason": "x", "ttl_secs": 59 }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "project": other, "secret": "OTHER_KEY", "reason": "x", "ttl_secs": 7_776_001 }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "project": other, "secret": "  ", "reason": "x" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "project": billing, "reason": "x" }),
            StatusCode::CONFLICT,
        ),
        (
            json!({ "project": "nope", "reason": "x" }),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (s, _) = request_access(&api, &token, body.clone()).await;
        assert_eq!(s, want, "{body}");
    }
    let (s, c) = request_access(
        &api,
        &token,
        json!({ "project": other, "secret": "OTHER_KEY", "reason": ok_reason }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "500 characters and default ttl");
    let (_, list) = api
        .call(
            "GET",
            "/v1/access-requests?status=pending",
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(list[0]["ttl_secs"], 3600);
    let (s, _) = request_access(
        &api,
        &token,
        json!({ "project": other, "secret": "OTHER_KEY", "reason": "dup" }),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "one pending request per secret");

    // Another agent cannot read it.
    let (_, intruder) = agent_for(&api, &owner, &[&billing]).await;
    let (s, _) = api
        .call(
            "GET",
            &format!("/v1/agent/access-requests/{}", c["id"].as_str().unwrap()),
            Some(&intruder),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // At most 3 pending per agent.
    for name in ["OTHER_TWO", "p3", "p4"] {
        let project = if name == "OTHER_TWO" {
            other.clone()
        } else {
            let (_, p) = api
                .call(
                    "POST",
                    "/v1/projects",
                    Some(&owner),
                    json!({ "name": name }),
                )
                .await;
            let p = p["id"].as_str().unwrap().to_owned();
            put_file(&api, &owner, &p, "K", json!({ "value": "v" })).await;
            p
        };
        let secret = if name == "OTHER_TWO" { name } else { "K" };
        let (s, h, body) = api
            .call_from(
                None,
                "POST",
                "/v1/agent/access-requests",
                Some(&token),
                json!({ "project": project, "secret": secret, "reason": "x" }),
            )
            .await;
        if name == "p4" {
            assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
            let retry: i64 = h["retry-after"].to_str().unwrap().parse().unwrap();
            assert!((1..=600).contains(&retry));
            assert_eq!(body["retry_after"], retry);
        } else {
            assert_eq!(s, StatusCode::ACCEPTED);
        }
    }
    // The other agent has its own quota.
    let (s, _) = request_access(
        &api,
        &intruder,
        json!({ "project": other, "secret": "OTHER_KEY", "reason": "x" }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);

    // Revoked agents cannot request; their pending requests leave the owner's queue and
    // cannot be approved.
    let (_, agents) = api
        .call("GET", "/v1/agents", Some(&owner), Value::Null)
        .await;
    let first = agents[0]["id"].as_str().unwrap();
    api.call(
        "DELETE",
        &format!("/v1/agents/{first}"),
        Some(&owner),
        Value::Null,
    )
    .await;
    let (s, _) = request_access(
        &api,
        &token,
        json!({ "project": other, "secret": "OTHER_KEY", "reason": "x" }),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (_, pending) = api
        .call(
            "GET",
            "/v1/access-requests?status=pending",
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(pending.as_array().unwrap().len(), 1);
    assert_eq!(
        decide(&api, &owner, c["id"].as_str().unwrap(), "approve").await,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn agent_without_projects_works_through_requests() {
    let (api, owner, billing, _) = setup().await;
    let (_, token) = agent_for(&api, &owner, &[]).await;
    let (s, me) = api
        .call("GET", "/v1/agent/me", Some(&token), Value::Null)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["projects"], json!([]));
    let (s, _) = resolve(&api, &token, json!({ "project": billing })).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, c) = request_access(
        &api,
        &token,
        json!({ "project": billing, "reason": "deploy the website" }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let id = c["id"].as_str().unwrap().to_owned();
    assert_eq!(decide(&api, &owner, &id, "approve").await, StatusCode::OK);
    let (s, _) = resolve(&api, &token, json!({ "project": billing })).await;
    assert_eq!(s, StatusCode::OK);
}

/// An agent like [`agent_for`], with the `keys.list` permission the catalog needs.
async fn lister_for(api: &Api, owner: &str, projects: &[&str]) -> (String, String) {
    let (s, a) = api
        .call(
            "POST",
            "/v1/agents",
            Some(owner),
            json!({ "name": "claude", "projects": projects, "permissions": ["keys.list"] }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    (
        a["id"].as_str().unwrap().to_owned(),
        a["token"].as_str().unwrap().to_owned(),
    )
}

async fn catalog(api: &Api, token: &str) -> (StatusCode, Value) {
    api.call("GET", "/v1/agent/catalog", Some(token), Value::Null)
        .await
}

#[tokio::test]
async fn catalog_lists_every_project_and_key_name_never_a_value() {
    let (api, owner, billing, _) = setup().await;
    let (_, global) = api
        .call(
            "POST",
            "/v1/projects",
            Some(&owner),
            json!({ "name": "GLOBAL" }),
        )
        .await;
    let global = global["id"].as_str().unwrap().to_owned();
    put_file(
        &api,
        &owner,
        &global,
        "DOKPLOY_API_KEY",
        json!({ "value": "dok_secret_value" }),
    )
    .await;
    put_file(
        &api,
        &owner,
        &global,
        "APPLE_KEY",
        json!({ "kind": "file", "filename": "AuthKey_SECRETNAME.p8", "content_b64": b64(P8.as_bytes()) }),
    )
    .await;
    let (agent_id, token) = lister_for(&api, &owner, &[]).await;

    // No project: every project and key name, nothing usable.
    let (s, c) = catalog(&api, &token).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        c,
        json!({ "projects": [
            { "id": global, "name": "GLOBAL", "access": "none", "expires_at": null, "secrets": [
                { "name": "APPLE_KEY", "kind": "file", "access": false, "expires_at": null },
                { "name": "DOKPLOY_API_KEY", "kind": "text", "access": false, "expires_at": null },
            ] },
            { "id": billing, "name": "billing", "access": "none", "expires_at": null, "secrets": [
                { "name": "STRIPE_KEY", "kind": "text", "access": false, "expires_at": null },
            ] },
        ] })
    );
    let text = c.to_string();
    for leak in [
        "dok_secret_value",
        "sk_live_abc",
        "AuthKey_SECRETNAME",
        "PRIVATE KEY",
        &b64(P8.as_bytes()),
    ] {
        assert!(!text.contains(leak), "{leak} in {text}");
    }

    // A key grant: partial, that key only.
    let (s, r) = request_access(
        &api,
        &token,
        json!({ "project": "GLOBAL", "secret": "DOKPLOY_API_KEY", "reason": "deploy" }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (s, a) = approve_with(
        &api,
        &owner,
        r["id"].as_str().unwrap(),
        json!({ "ttl_secs": 7200 }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let key_until = a["granted_until"].as_i64().unwrap();
    let (_, c) = catalog(&api, &token).await;
    assert_eq!(c["projects"][0]["access"], "partial");
    assert_eq!(c["projects"][0]["expires_at"], Value::Null);
    assert_eq!(
        c["projects"][0]["secrets"],
        json!([
            { "name": "APPLE_KEY", "kind": "file", "access": false, "expires_at": null },
            { "name": "DOKPLOY_API_KEY", "kind": "text", "access": true, "expires_at": key_until },
        ])
    );
    assert_eq!(c["projects"][1]["access"], "none");

    // The whole project: full, every key.
    let (_, r) = request_access(
        &api,
        &token,
        json!({ "project": billing, "reason": "billing work" }),
    )
    .await;
    let (_, a) = approve_with(
        &api,
        &owner,
        r["id"].as_str().unwrap(),
        json!({ "ttl_secs": 3600 }),
    )
    .await;
    let project_until = a["granted_until"].as_i64().unwrap();
    let (_, c) = catalog(&api, &token).await;
    assert_eq!(
        c["projects"][1],
        json!({ "id": billing, "name": "billing", "access": "full", "expires_at": project_until, "secrets": [
            { "name": "STRIPE_KEY", "kind": "text", "access": true, "expires_at": project_until },
        ] })
    );

    // Permanent scope: full, no end.
    let (_, permanent) = lister_for(&api, &owner, &[&billing]).await;
    let (_, c) = catalog(&api, &permanent).await;
    assert_eq!(c["projects"][1]["access"], "full");
    assert_eq!(c["projects"][1]["expires_at"], Value::Null);
    assert_eq!(c["projects"][1]["secrets"][0]["access"], true);
    assert_eq!(c["projects"][1]["secrets"][0]["expires_at"], Value::Null);

    // Audited, without values.
    let (_, log) = api
        .call("GET", "/v1/audit", Some(&owner), Value::Null)
        .await;
    let entry = log
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "agent.catalog" && e["actor"] == format!("agent:{agent_id}"))
        .expect("agent.catalog audited");
    assert_eq!(entry["allowed"], true);

    // Revoked: 401.
    let (s, _) = api
        .call(
            "DELETE",
            &format!("/v1/agents/{agent_id}"),
            Some(&owner),
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = catalog(&api, &token).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn catalog_lists_every_secret_name_with_access_and_no_value() {
    let (api, owner, billing, other, _, plain) = access_setup().await;
    let (s, r) = api
        .call("GET", "/v1/agent/catalog", Some(&plain), Value::Null)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "keys.list is opt-in");
    assert!(r["error"].as_str().unwrap().contains("keys.list"));

    let (s, a) = api
        .call(
            "POST",
            "/v1/agents",
            Some(&owner),
            json!({ "name": "lister", "projects": [billing], "permissions": ["keys.list"] }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let token = a["token"].as_str().unwrap().to_owned();
    let (_, me) = api
        .call("GET", "/v1/agent/me", Some(&token), Value::Null)
        .await;
    assert_eq!(me["permissions"], json!(["keys.list"]));
    let (_, agents) = api
        .call("GET", "/v1/agents", Some(&owner), Value::Null)
        .await;
    assert_eq!(agents[0]["permissions"], json!([]));
    assert_eq!(agents[1]["permissions"], json!(["keys.list"]));
    let (s, _) = api
        .call(
            "POST",
            "/v1/agents",
            Some(&owner),
            json!({ "name": "x", "projects": [], "permissions": ["vault.unlock"] }),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "unknown permission");

    let (s, c) = api
        .call("GET", "/v1/agent/catalog", Some(&token), Value::Null)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        c,
        json!({ "projects": [
            { "id": billing, "name": "billing", "access": "full", "expires_at": null, "secrets": [
                { "name": "STRIPE_KEY", "kind": "text", "access": true, "expires_at": null }
            ] },
            { "id": other, "name": "other", "access": "none", "expires_at": null, "secrets": [
                { "name": "OTHER_KEY", "kind": "text", "access": false, "expires_at": null },
                { "name": "OTHER_TWO", "kind": "text", "access": false, "expires_at": null }
            ] }
        ] })
    );
    let text = c.to_string();
    assert!(!text.contains("sk_live_abc") && !text.contains("o_secret") && !text.contains("o_two"));

    let (_, r) = request_access(
        &api,
        &token,
        json!({ "project": other, "secret": "OTHER_KEY", "reason": "test" }),
    )
    .await;
    let id = r["id"].as_str().unwrap().to_owned();
    assert_eq!(decide(&api, &owner, &id, "approve").await, StatusCode::OK);
    let (_, c) = api
        .call("GET", "/v1/agent/catalog", Some(&token), Value::Null)
        .await;
    let other_project = &c["projects"][1];
    assert_eq!(other_project["access"], "partial");
    assert_eq!(other_project["secrets"][0]["access"], true);
    assert!(other_project["secrets"][0]["expires_at"].is_i64());
    assert_eq!(other_project["secrets"][1]["access"], false);

    let (s, _) = api
        .call("GET", "/v1/agent/catalog", Some(&owner), Value::Null)
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "agents only");
}

#[tokio::test]
async fn catalog_needs_the_keys_list_permission() {
    let (api, owner, billing, _) = setup().await;
    let (_, plain) = agent_for(&api, &owner, &[&billing]).await;
    let (s, r) = catalog(&api, &plain).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "keys.list is opt-in");
    assert!(r["error"].as_str().unwrap().contains("keys.list"), "{r}");
    assert!(!r.to_string().contains("STRIPE_KEY"));

    let (_, lister) = lister_for(&api, &owner, &[]).await;
    let (s, _) = catalog(&api, &lister).await;
    assert_eq!(s, StatusCode::OK);
    let (_, me) = api
        .call("GET", "/v1/agent/me", Some(&lister), Value::Null)
        .await;
    assert_eq!(me["permissions"], json!(["keys.list"]));
    let (_, agents) = api
        .call("GET", "/v1/agents", Some(&owner), Value::Null)
        .await;
    assert_eq!(agents[0]["permissions"], json!([]));
    assert_eq!(agents[1]["permissions"], json!(["keys.list"]));

    let (s, _) = api
        .call(
            "POST",
            "/v1/agents",
            Some(&owner),
            json!({ "name": "x", "projects": [], "permissions": ["vault.unlock"] }),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "unknown permission");
}
