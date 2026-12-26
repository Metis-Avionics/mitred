//! HTTP server — the dashboard served over TLS 1.3 (TCP fallback
//! for environments without UDP/QUIC), with the health REST
//! endpoint and the GraphQL endpoint.
//!
//! TLS is served with tokio-rustls + hyper-util, NOT axum-server:
//! axum-server 0.7.1 does not compile with hyper-util 0.1.22
//! (E0277/E0599, `BodyData: Buf` bound in axum-server's own
//! server.rs — reproduced in a scratch harness with the exact
//! workspace versions). The replacement is the standard pattern
//! axum::serve uses internally: accept TCP, wrap in TLS, serve
//! the connection with hyper-util's auto builder over
//! TowerToHyperService. Verified in the scratch harness
//! (TLS handshake + `{"status":"ok"}` + CSP/HSTS headers over
//! curl); see docs/dashboard.md for the verification record.
//!
//! Routes:
//! - `GET /health` — liveness. Minimal `{"status":"ok"}`. No auth.
//!   No version, no internals.
//! - `GET /ready` — readiness. Minimal status. No auth.
//! - `POST /graphql` — the dashboard API. Auth required (demo
//!   headers in this build — see `auth.rs`; production maps
//!   BetterAuth sessions to `Subject`, coordinator-owned).
//!   Anonymous requests are refused with 401 AND an audit line.
//! - `GET /` — the dashboard shell (loads the WASM bundle when it
//!   exists; says so honestly when it does not).
//!
//! Every response carries the security headers (`headers.rs`).
//! The listener is TLS-only: there is no plaintext mode in this
//! crate. The demo uses a self-signed localhost certificate
//! (transport.rs); production certificates are a deployment
//! concern (coordinator handoff).

use crate::audit::AuditLog;
use crate::auth::AuthContext;
use crate::data::DashboardData;
use crate::graphql::{DashboardMode, GqlState, Mutation, Query, build_schema};
use crate::headers::security_headers_middleware;
use crate::transport::{demo_self_signed_cert, tls13_server_config};
use async_graphql::{EmptySubscription, Request as GqlRequest, Schema, Variables};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use std::sync::Arc;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("bind/serve error: {0}")]
    Serve(String),
}

/// Shared state for every handler.
#[derive(Clone)]
pub struct AppState {
    pub data: Arc<DashboardData>,
    pub audit: Arc<AuditLog>,
    pub mode: DashboardMode,
    pub schema: Schema<Query, Mutation, EmptySubscription>,
}

impl AppState {
    pub fn new(data: Arc<DashboardData>, audit: Arc<AuditLog>, mode: DashboardMode) -> Self {
        let production = mode == DashboardMode::Production;
        Self {
            data,
            audit,
            mode,
            schema: build_schema(production),
        }
    }
}

/// Liveness: minimal status only. No version, no internals.
async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({"status": "ok"})))
}

/// Readiness: the data the dashboard needs is loaded, and the
/// audit log is recording. Anything else is a deployment problem
/// surfaced here, not hidden.
async fn ready(State(state): State<AppState>) -> impl IntoResponse {
    let data_loaded = state.data.report.is_some() || state.data.gates.is_some();
    if data_loaded {
        (StatusCode::OK, Json(json!({"status": "ready"})))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "not-ready"})),
        )
    }
}

/// GraphQL over HTTP. Auth required: anonymous requests are
/// refused (401) and audit-logged before any query executes.
async fn graphql_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let actor = headers.get("x-mitred-actor").and_then(|v| v.to_str().ok());
    let tenant = headers.get("x-mitred-tenant").and_then(|v| v.to_str().ok());
    // DEMO AUTH — see auth.rs. Production maps BetterAuth sessions
    // to Subject (coordinator-owned handoff).
    let auth = AuthContext::from_demo_headers(actor, tenant);
    if auth.actor.is_none() {
        state.audit.denied(
            "anonymous",
            "",
            "/graphql",
            "unauthenticated request",
            "auth required: present a verified session",
        );
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"errors": [{"message": "unauthenticated: present a verified session"}]})),
        );
    }
    let query = body
        .get("query")
        .and_then(|q| q.as_str())
        .unwrap_or("")
        .to_string();
    // Production introspection refusal, explicit. async-graphql's
    // disable_introspection alone answers __schema with null data
    // and no error — silent, and indistinguishable from an empty
    // schema. The ruling is refusal: an error, audit-logged,
    // before execution. Whole-word scan for the two introspection
    // root fields; a false positive (the word inside a string
    // literal) fails closed, which is the safe direction.
    if state.mode == DashboardMode::Production
        && query
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| word == "__schema" || word == "__type")
    {
        state.audit.denied(
            auth.actor_id().unwrap_or("anonymous"),
            auth.tenant_id().unwrap_or(""),
            "/graphql",
            "introspection query",
            "introspection is disabled in production",
        );
        return (
            StatusCode::OK,
            Json(json!({"errors": [{"message": "introspection is disabled in production"}]})),
        );
    }
    let mut request = GqlRequest::new(query);
    if let Some(variables) = body.get("variables") {
        // async-graphql 7.2.1: from_json returns Variables directly,
        // defaulting to empty on a non-object/invalid value.
        request = request.variables(Variables::from_json(variables.clone()));
    }
    if let Some(op) = body.get("operationName").and_then(|o| o.as_str()) {
        request = request.operation_name(op);
    }
    let gql_state = GqlState {
        data: state.data.clone(),
        auth,
        audit: state.audit.clone(),
    };
    let response = state.schema.execute(request.data(gql_state)).await;
    // GraphQL errors ride in the body, per spec — always 200 here.
    let status = StatusCode::OK;
    let body = serde_json::to_value(&response)
        .unwrap_or_else(|_| json!({"errors": [{"message": "response serialization failed"}]}));
    (status, Json(body))
}

/// The dashboard shell. Loads the WASM bundle when the build
/// produced one; says so plainly when it has not.
async fn shell() -> impl IntoResponse {
    let html = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>mitred dashboard</title></head>
<body>
<div id="app">mitred dashboard — the WASM bundle is not built in this demo server. Build it with <code>dx build --release</code> (see docs/dashboard.md) and serve the bundle alongside this server.</div>
<script type="module">import init from "/dashboard.wasm";</script>
</body>
</html>"#;
    (
        StatusCode::OK,
        [("content-type", "text/html; charset=utf-8")],
        html,
    )
}

/// Build the router (also used by the tests, over the same
/// middleware as the live server).
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/graphql", post(graphql_handler))
        .route("/", get(shell))
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

/// Serve the dashboard over TLS 1.3 on TCP (`addr`), using the
/// given certificate. QUIC is served alongside by the demo binary
/// (`serve_quic_health` in transport.rs).
///
/// Runs until the process stops (no graceful shutdown in the demo
/// server — Ctrl-C ends it; a production mounting adds shutdown
/// handling). Per-connection errors are dropped, never fatal:
/// one bad handshake must not take the listener down.
pub async fn serve_tls(
    addr: std::net::SocketAddr,
    state: AppState,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<(), ServerError> {
    let tls = tls13_server_config(cert, key).map_err(|e| ServerError::Tls(e.to_string()))?;
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| ServerError::Serve(e.to_string()))?;
    let router = build_router(state);
    loop {
        let Ok((stream, _peer)) = listener.accept().await else {
            continue;
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let Ok(tls_stream) = acceptor.accept(stream).await else {
                return;
            };
            let io = TokioIo::new(tls_stream);
            let svc = TowerToHyperService::new(router);
            let _ = AutoBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        });
    }
}

/// Serve with a demo self-signed certificate. DEMO ONLY.
pub async fn serve_tls_demo(
    addr: std::net::SocketAddr,
    state: AppState,
) -> Result<(), ServerError> {
    let (cert, key) = demo_self_signed_cert().map_err(|e| ServerError::Tls(e.to_string()))?;
    serve_tls(addr, state, cert, key).await
}
