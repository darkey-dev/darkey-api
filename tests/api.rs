use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use darkey_api::{AppState, open_db, router};
use darkey_core::KdfParams;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

struct Api {
    app: Router,
    _dir: tempfile::TempDir,
}

impl Api {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = open_db(&dir.path().join("t.db")).await.unwrap();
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
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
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
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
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
