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
        let app = router(AppState::new(db, KdfParams::INSECURE_FOR_TESTS));
        Self { app, _dir: dir }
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
