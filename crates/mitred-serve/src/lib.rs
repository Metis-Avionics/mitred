//! `mitred-serve` — the serve seam: the deterministic loopback HTTP
//! target the mitred security-scanning lane exercises.
//!
//! **Standalone non-member crate** (see `Cargo.toml`): CI and local
//! builds go through `cargo build --manifest-path
//! crates/mitred-serve/Cargo.toml --locked`; it is deliberately not a
//! workspace member. It closes the recorded blocker of
//! `fixtures/scanning/findings-mitred-self.json` ("the repo has no
//! serveable HTTP target"; `http://127.0.0.1:8857` was the RESERVED
//! self-scan address of record) — this crate binds exactly that
//! address by default.
//!
//! # The surface (six routes + the loud fallback)
//!
//! | route | method | shape |
//! |---|---|---|
//! | `/healthz` | GET | `{"status":"ok","service":"mitred-serve","version":"…"}` |
//! | `/interchange/summary` | GET | the static `mitred.interchange.v1` document of record (the self-dogfood interchange of the nine battery crates, embedded at compile time) |
//! | `/findings` | GET | the in-memory findings ledger view — one `mitred.findings/v1` artifact per accepted POST, arrival order, postures never merged |
//! | `/ingest/findings` | POST | accepts a `mitred.findings/v1` artifact (bounded, adapter-validated) → `201` with the deterministic `artifact_id`; duplicate ids are idempotent (`accepted:false`) |
//! | `/heat/{surface}` | GET | deterministic per-token JSON (`fnv1a-32 mod 101` + band); the parameterized surface the scanners exercise |
//! | *(fallback)* | * | `404` `{"error":{"code":"no-route","path":"…"}}` |
//!
//! # Determinism (the two-run gate)
//!
//! Every rendered byte is a function of the request alone: no clock
//! and no randomness reach a response. `/interchange/summary` and
//! `/healthz` are constants; `/heat/{surface}` derives from the
//! surface token; the ledger view is a function of the accepted
//! artifacts (arrival order, canonical serialization). Two boots
//! render the same bytes for the same requests — asserted by the
//! crate tests and by the CI boot step.
//!
//! # The rejection shapes (documented, one shape)
//!
//! Every programmatic rejection is
//! `{"error":{"code":"<kebab>","detail":"<bounded>"}}` —
//!
//! | status | code | when |
//! |---|---|---|
//! | 400 | `malformed-json` | the POST body is not JSON |
//! | 400 | `schema-pin` | posted `schema` ≠ `mitred.findings/v1` |
//! | 400 | `unknown-value` | a tool/scan_kind/severity/confidence enum field |
//! | 400 | `field-shape` | an id/title/excerpt/reference/adapter invariant |
//! | 400 | `target-out-of-scope` | posted `target_ref` ≠ `[`TARGET_OF_RECORD`]` (the ledger never names another origin) |
//! | 400 | `meta-shape` | `scan_meta` over bounds or non-string values |
//! | 400 | `surface-shape` | `/heat` token charset/length violation |
//! | 413 | `observations-over-bound` | an artifact above [`findings::MAX_OBSERVATIONS`] |
//! | 413 | `ledger-overflow` | more than [`findings::MAX_ARTIFACTS`] distinct artifacts |
//! | 415 | `content-type` | POST body not `application/json` |
//! | 413 | *(axum default body-limit reply)* | body above [`APP_BODY_LIMIT`] |
//!
//! # Power-of-Ten posture
//!
//! No `unwrap`/`expect` in non-test code; every parse is a typed
//! rejection; every list is bounded; the mutex guard is never held
//! across an `await`; a poisoned shared-state lock renders a loud
//! `500` (`ledger-unavailable`), never a panic. NO SQL database
//! exists anywhere — the honest posture (scanners probe the HTTP
//! parameters and record what happens, including the rejection of
//! injection strings by [`crate::findings`] and [`crate::heat`]).
//!
//! Loopback-only by construction: the server binds `127.0.0.1`; the
//! findings contract rejects any target that is not the
//! `[`TARGET_OF_RECORD`]` origin; no TLS, no external network calls,
//! no filesystem writes at runtime.

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

pub mod findings;
pub mod heat;

use findings::FindingsLedger;

/// The one rejection type every handler renders (`{"error":{"code","detail"}}`).
#[derive(Debug, Clone)]
pub struct Rejection {
    /// The HTTP status.
    pub status: StatusCode,
    /// The kebab-case machine code.
    pub code: String,
    /// The bounded, control-char-free human detail.
    pub detail: String,
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        rejection(self.status, &self.code, &self.detail)
    }
}

/// The static interchange document of record: the self-dogfood
/// interchange (`mitred.interchange.v1`) of the nine battery crates —
/// byte-identical to what the CI self-dogfood ingests, embedded at
/// compile time so `/interchange/summary` is a pure constant.
pub const INTERCHANGE_SELF: &str =
    include_str!("../../../fixtures/interchange/mitred-self.json");

/// The request-body bound (bytes). A findings/v1 artifact of the
/// contract's documented size (≤ 10k observations, ≤ 2000-char excerpts)
/// orders of magnitude below it; anything larger is attacker-shaped and
/// is cut at the boundary before parsing sees it.
pub const APP_BODY_LIMIT: usize = 65_536;

/// The state: one mutex-guarded, bounded, in-memory findings ledger.
#[derive(Clone, Default)]
pub struct AppState {
    ledger: Arc<Mutex<FindingsLedger>>,
}

/// Health endpoint — the boot probe every CI scan job waits on.
async fn healthz() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "mitred-serve",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// The static `mitred.interchange.v1` document of record (a constant).
async fn interchange_summary() -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        INTERCHANGE_SELF,
    )
        .into_response()
}

/// The in-memory findings ledger view: one schema-valid
/// `mitred.findings/v1` artifact per accepted POST, in acceptance
/// order. Postures stay per-artifact (never merged — a merged posture
/// would let a passive observation anchor exploit claims).
async fn findings_view(State(state): State<AppState>) -> Response {
    let guard = match state.ledger.lock() {
        Ok(ledger) => ledger,
        Err(poisoned) => return ledger_unavailable(&poisoned),
    };
    let (artifacts, observation_count) = guard.view();
    Json(json!({
        "artifacts": artifacts,
        "artifact_count": artifacts.len(),
        "observation_count": observation_count,
        "note": "in-memory ledger view — one mitred.findings/v1 artifact per accepted POST /ingest/findings, in acceptance order; scan_kind is per-artifact, never merged",
    }))
    .into_response()
}

/// Accept a `mitred.findings/v1` artifact into the in-memory ledger.
/// Bounded, fully validated (schema pin, enums, per-tool adapter
/// invariants, loopback-only target of record), deterministic ids and
/// responses; a duplicate artifact is an idempotent no-op.
async fn ingest_findings(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .map(axum::http::HeaderValue::to_str)
        .and_then(|result| result.ok())
        .unwrap_or("");
    let content_type = findings::normalize_content_type(content_type);
    if content_type != "application/json" {
        return rejection(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "content-type",
            "POST /ingest/findings requires Content-Type: application/json (optional ;charset parameter is tolerated)",
        );
    }

    let mut guard = match state.ledger.lock() {
        Ok(ledger) => ledger,
        Err(poisoned) => return ledger_unavailable(&poisoned),
    };
    match guard.accept(&body) {
        Ok(accepted) => {
            let status = if accepted.duplicate {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (
                status,
                Json(json!({
                    "accepted": true,
                    "duplicate": accepted.duplicate,
                    "artifact_id": accepted.artifact_id,
                    "artifact_observations": accepted.observations,
                    "ledger_artifacts": accepted.ledger_artifacts,
                })),
            )
                .into_response()
        }
        Err(rejection) => rejection.into_response(),
    }
}

/// The deterministic `/heat/{surface}` render: the parameterized HTTP
/// surface the scanners exercise. Injection strings are rejected by
/// the token grammar before anything is derived, and the outcome is
/// honest either way — the scanners record what actually happened.
async fn heat_surface(Path(surface): Path<String>) -> Response {
    match heat::parse_surface(&surface) {
        Ok(token) => {
            let heat_value = heat::heat(&token);
            Json(json!({
                "surface": token,
                "heat": heat_value,
                "band": heat::band(heat_value),
                "derivation": heat::DERIVATION,
                "note": "deterministic surface heat — a function of the surface token alone; no clock, no database",
                "service": "mitred-serve",
                "version": env!("CARGO_PKG_VERSION"),
            }))
            .into_response()
        }
        Err(Rejection {
            status,
            code,
            detail,
        }) => rejection(status, &code, &detail),
    }
}

/// The loud fallback: an unknown route is a documented error shape,
/// never a silent empty body.
async fn not_found(uri: axum::http::Uri) -> Response {
    rejection(StatusCode::NOT_FOUND, "no-route", uri.path())
}

/// The one rejection shape (`{"error":{"code","detail"}}`).
fn rejection(status: StatusCode, code: &str, detail: &str) -> Response {
    (status, Json(json!({ "error": { "code": code, "detail": detail } }))).into_response()
}

/// A poisoned lock means a previous handler panicked — serving from
/// that state is dishonest: loud 500, naming the seam.
fn ledger_unavailable<E: std::fmt::Display>(poisoned: &E) -> Response {
    rejection(
        StatusCode::INTERNAL_SERVER_ERROR,
        "ledger-unavailable",
        &format!(
            "the findings ledger mutex is poisoned; the guarding handler above this one panicked ({poisoned})"
        ),
    )
}

/// The full application (routes + body bound + loud fallback), state
/// included. Pure: every call yields the same routes.
pub fn app() -> Router {

    Router::new()
        .route("/healthz", get(healthz))
        .route("/interchange/summary", get(interchange_summary))
        .route("/findings", get(findings_view))
        .route("/ingest/findings", post(ingest_findings))
        .route("/heat/{surface}", get(heat_surface))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(APP_BODY_LIMIT))
        .with_state(AppState::default())
}

/// The serve port — the reserved self-scan address of record
/// (`fixtures/scanning/findings-mitred-self.json`).
pub const SERVE_PORT: u16 = 8857;

/// The serve address: loopback `127.0.0.1`, port [`SERVE_PORT`]. The
/// target contract is loopback-only by construction.
pub const SERVE_ADDR: std::net::SocketAddr = std::net::SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    SERVE_PORT,
);

/// The serve-loop error (loud, Displayed by the binary).
#[derive(Debug)]
pub enum ServeError {
    /// The bind failed (address in use, permission, …).
    Bind(std::io::Error),
    /// The serve loop ended with an error.
    Serve(std::io::Error),
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bind(error) => write!(formatter, "bind: {error}"),
            Self::Serve(error) => write!(formatter, "serve loop: {error}"),
        }
    }
}

impl std::error::Error for ServeError {}

/// Bind the serve seam on [`SERVE_ADDR`]. The OS-level scope guard:
/// whatever happens at runtime, the server only ever listens on
/// loopback.
pub async fn bind_serve_addr() -> Result<tokio::net::TcpListener, std::io::Error> {
    tokio::net::TcpListener::bind(("127.0.0.1", SERVE_PORT)).await
}

/// Serve the application with graceful Ctrl-C/SIGINT shutdown. Errors
/// surface as [`ServeError`]; the SIGINT registration failure falls
/// back loud (stderr), never silent.
pub async fn serve(listener: tokio::net::TcpListener) -> Result<(), ServeError> {
    axum::serve(listener, app())
        .with_graceful_shutdown(async {
            if tokio::signal::ctrl_c().await.is_err() {
                // SIGINT is how every driver stops this process; if the
                // registration fails the serve loop itself will still
                // end (its caller gets its io result) — but the miss is
                // recorded here, loudly.
                eprintln!(
                    "mitred-serve: ctrl_c registration unavailable — the serve loop ends only on its own io result"
                );
            }
        })
        .await
        .map_err(ServeError::Serve)
}

#[cfg(test)]
mod tests;
