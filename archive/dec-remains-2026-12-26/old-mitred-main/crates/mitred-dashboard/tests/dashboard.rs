//! Dashboard integration tests — the brief's demonstration
//! checklist, as tests. Each test names the ruling it proves.
//!
//! - /health returns minimal status, no version string.
//! - A GraphQL query returns dashboard data (own tenant).
//! - A cross-tenant query is refused AND audit-logged.
//! - Introspection is refused in production mode (allowed in dev).
//! - Mutations are refused (unsigned and signed — the signer is
//!   a stub until daf-crypto lands).
//! - Denied access is audit-logged (F-12, dashboard surface).
//! - Security headers are present on 200s and on errors.
//! - Complexity limits are enforced (101 aliased fields > 100).
//!   Depth limits are configured (10) but cannot be triggered by
//!   the current shallow schema — see the unit test in
//!   graphql.rs, which proves the mechanism with a lower limit.

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use mitred_dashboard::{AppState, AuditLog, DashboardMode, build_router, demo_data};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn prod_state() -> (AppState, Arc<AuditLog>) {
    let audit = Arc::new(AuditLog::new_memory());
    let state = AppState::new(
        Arc::new(demo_data().expect("demo data builds")),
        audit.clone(),
        DashboardMode::Production,
    );
    (state, audit)
}

fn dev_state() -> AppState {
    AppState::new(
        Arc::new(demo_data().expect("demo data builds")),
        Arc::new(AuditLog::new_memory()),
        DashboardMode::Development,
    )
}

async fn graphql_post(
    router: axum::Router,
    actor: Option<&str>,
    tenant: Option<&str>,
    query: &str,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header("content-type", "application/json");
    if let Some(actor) = actor {
        req = req.header("x-mitred-actor", actor);
    }
    if let Some(tenant) = tenant {
        req = req.header("x-mitred-tenant", tenant);
    }
    let req = req
        .body(Body::from(
            serde_json::to_string(&json!({ "query": query })).unwrap(),
        ))
        .unwrap();
    let res = router.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    (status, value)
}

#[tokio::test]
async fn health_returns_minimal_status_no_version() {
    let (state, _audit) = prod_state();
    let router = build_router(state);
    let req = Request::builder()
        .uri("/health")
        .body(Body::empty())
        .unwrap();
    let res = router.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    // Security headers on the health endpoint too.
    assert!(res.headers().contains_key("content-security-policy"));
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let body = String::from_utf8(bytes.to_vec()).unwrap();
    assert_eq!(body, r#"{"status":"ok"}"#);
    // No version string, no internals.
    assert!(!body.contains(env!("CARGO_PKG_VERSION")));
    assert!(!body.contains("mitred"));
}

#[tokio::test]
async fn ready_returns_ready() {
    let (state, _audit) = prod_state();
    let router = build_router(state);
    let req = Request::builder()
        .uri("/ready")
        .body(Body::empty())
        .unwrap();
    let res = router.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        String::from_utf8(bytes.to_vec()).unwrap(),
        r#"{"status":"ready"}"#
    );
}

#[tokio::test]
async fn graphql_query_returns_dashboard_data() {
    let (state, _audit) = prod_state();
    let router = build_router(state);
    let (_status, value) = graphql_post(
        router,
        Some("alice"),
        Some("demo-tenant"),
        "{ findings { id title severity proved } gates { allPass } heatmap { coveragePct } manifest { rootHex leafCount } }",
    )
    .await;
    assert!(value.get("errors").is_none(), "unexpected errors: {value}");
    let findings = value["data"]["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0]["id"], "F-01");
    assert_eq!(findings[1]["id"], "F-02");
    assert_eq!(value["data"]["gates"]["allPass"], true);
    assert!(value["data"]["manifest"]["rootHex"].as_str().unwrap().len() == 64);
}

#[tokio::test]
async fn cross_tenant_query_refused_and_audit_logged() {
    let (state, audit) = prod_state();
    let router = build_router(state);
    let (_status, value) =
        graphql_post(router, Some("bob"), Some("tenant-b"), "{ findings { id } }").await;
    // Refused: errors present, no findings data.
    let errors = value.get("errors").expect("errors present");
    assert!(!errors.as_array().unwrap().is_empty());
    assert!(value["data"]["findings"].is_null());
    // And the denial is audit-logged (F-12 for this surface).
    let lines = audit.lines();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].outcome, "denied");
    assert_eq!(lines[0].actor, "bob");
    assert!(lines[0].reason.contains("tenant"));
    let json = serde_json::to_string(&lines[0]).unwrap();
    assert!(!json.contains("password"));
    assert!(!json.contains("token"));
}

#[tokio::test]
async fn anonymous_graphql_refused_and_audit_logged() {
    let (state, audit) = prod_state();
    let router = build_router(state);
    let (status, _value) = graphql_post(router, None, None, "{ findings { id } }").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(audit.denied_count(), 1);
}

#[tokio::test]
async fn introspection_refused_in_production_allowed_in_dev() {
    let introspection = "{ __schema { queryType { name } } }";
    let (state, _audit) = prod_state();
    let router = build_router(state);
    let (_status, value) =
        graphql_post(router, Some("alice"), Some("demo-tenant"), introspection).await;
    let errors = value.get("errors").expect("errors present in production");
    assert!(!errors.as_array().unwrap().is_empty());
    assert!(
        errors[0]["message"]
            .as_str()
            .unwrap()
            .contains("introspection")
    );

    let router = build_router(dev_state());
    let (_status, value) =
        graphql_post(router, Some("alice"), Some("demo-tenant"), introspection).await;
    assert!(
        value.get("errors").is_none(),
        "dev allows introspection: {value}"
    );
    assert_eq!(value["data"]["__schema"]["queryType"]["name"], "Query");
}

#[tokio::test]
async fn mutations_refused_unsigned_and_signed() {
    let mutation = "mutation { advanceDisclosure(findingId: \"F-01\", step: \"sent\") }";
    let (state, audit) = prod_state();
    let router = build_router(state);
    let (_status, value) = graphql_post(router, Some("alice"), Some("demo-tenant"), mutation).await;
    let errors = value.get("errors").expect("unsigned mutation refused");
    assert!(errors[0]["message"].as_str().unwrap().contains("signature"));

    let mutation_signed = "mutation { advanceDisclosure(findingId: \"F-01\", step: \"sent\", signature: \"deadbeef\") }";
    let (state, _audit) = prod_state();
    let router = build_router(state);
    let (_status, value) =
        graphql_post(router, Some("alice"), Some("demo-tenant"), mutation_signed).await;
    // The signer is a stub until daf-crypto lands: even a
    // presented signature cannot be verified, so it is refused.
    let errors = value.get("errors").expect("signed mutation refused (stub)");
    assert!(
        errors[0]["message"]
            .as_str()
            .unwrap()
            .contains("daf-crypto")
    );
    assert!(audit.denied_count() >= 1);
}

#[tokio::test]
async fn security_headers_on_errors_too() {
    let (state, _audit) = prod_state();
    let router = build_router(state);
    let req = Request::builder()
        .uri("/does-not-exist")
        .body(Body::empty())
        .unwrap();
    let res = router.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let headers = res.headers();
    assert!(headers.contains_key("content-security-policy"));
    assert_eq!(
        headers.get("x-frame-options").unwrap().to_str().unwrap(),
        "DENY"
    );
    assert!(headers.contains_key("strict-transport-security"));
}

#[tokio::test]
async fn complexity_limit_enforced() {
    // 101 aliased `findings` fields: each costs >1 complexity,
    // so the total exceeds the 100 limit and the query is refused.
    let mut query = String::from("{ ");
    for i in 0..101 {
        query.push_str(&format!("f{i}: findings {{ id }} "));
    }
    query.push('}');
    let (state, _audit) = prod_state();
    let router = build_router(state);
    let (_status, value) = graphql_post(router, Some("alice"), Some("demo-tenant"), &query).await;
    let errors = value.get("errors").expect("complexity error present");
    assert!(
        errors[0]["message"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("too complex")
    );
}
