use std::collections::BTreeSet;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use darkey_api::{AppState, OPENAPI_YAML, open_db, router};
use darkey_core::KdfParams;
use http_body_util::BodyExt;
use serde_norway::Value;
use tower::ServiceExt;

const METHODS: [&str; 5] = ["get", "post", "put", "delete", "patch"];

fn spec_operations() -> BTreeSet<(String, String)> {
    let spec: Value = serde_norway::from_str(OPENAPI_YAML).expect("openapi.yaml is valid YAML");
    assert_eq!(spec["openapi"].as_str(), Some("3.1.0"));
    let mut ops = BTreeSet::new();
    for (path, item) in spec["paths"].as_mapping().expect("paths") {
        let path = path.as_str().unwrap();
        for (key, _) in item.as_mapping().unwrap() {
            let key = key.as_str().unwrap();
            if METHODS.contains(&key) {
                ops.insert((key.to_owned(), path.to_owned()));
            }
        }
    }
    ops
}

/// `(method, path)` of every `.route(..)` in `router()`, read from its source: axum offers no
/// way to list the routes of a built `Router`.
fn router_operations() -> BTreeSet<(String, String)> {
    let src = include_str!("../src/lib.rs");
    let start = src.find("pub fn router(").expect("router() in lib.rs");
    let body = &src[start..];
    let body = &body[..body.find("\n}\n").expect("end of router()")];
    let mut ops = BTreeSet::new();
    for chunk in body.split(".route(").skip(1) {
        let chunk = chunk.trim_start();
        let path = chunk
            .strip_prefix('"')
            .and_then(|c| c.split('"').next())
            .expect("route path literal");
        let handlers = &chunk[path.len() + 2..];
        let mut depth = 1;
        let end = handlers
            .char_indices()
            .find(|&(_, c)| {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                depth == 0
            })
            .map(|(i, _)| i)
            .expect("closing paren of .route(");
        let handlers = &handlers[..end];
        let mut found = false;
        for method in METHODS {
            let call = format!("{method}(");
            let mut rest = handlers;
            while let Some(i) = rest.find(&call) {
                let before = rest[..i].chars().last();
                if !before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ':') {
                    ops.insert((method.to_owned(), path.to_owned()));
                    found = true;
                }
                rest = &rest[i + call.len()..];
            }
        }
        assert!(found, "no method found for route {path}");
    }
    ops
}

#[test]
fn every_route_is_in_the_spec_and_back() {
    let spec = spec_operations();
    let routes = router_operations();
    assert!(routes.len() > 15, "router parsing found only {routes:?}");
    let missing: Vec<_> = routes.difference(&spec).collect();
    assert!(
        missing.is_empty(),
        "routes missing from openapi.yaml: {missing:?}"
    );
    let extra: Vec<_> = spec.difference(&routes).collect();
    assert!(
        extra.is_empty(),
        "openapi.yaml documents unknown routes: {extra:?}"
    );
}

/// Independent of the source parsing above: every documented operation reaches a handler.
#[tokio::test]
async fn every_documented_operation_is_routed() {
    let dir = tempfile::tempdir().unwrap();
    let db = open_db(&dir.path().join("t.db")).await.unwrap();
    let app = router(AppState::new(db, KdfParams::INSECURE_FOR_TESTS));
    for (method, path) in spec_operations() {
        let uri = path.replace("{id}", "x").replace("{name}", "X");
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.to_uppercase().as_str())
                    .uri(&uri)
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_ne!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
        assert!(
            status != StatusCode::NOT_FOUND || !body.is_empty(),
            "{method} {path} is not routed"
        );
    }
}
