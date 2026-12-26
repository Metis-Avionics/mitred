//! mitred-dashboard — the mitred dashboard.
//!
//! A Dioxus web UI over the mitred data model (findings, gates,
//! threat graph, evidence, per-tenant compliance), served over
//! TLS 1.3 with a QUIC transport, a GraphQL API, and a health
//! REST endpoint. Fail-closed throughout: auth on every route
//! except `/health` and `/ready`, tenant-scoped resolvers,
//! allowlisted + ML-DSA-signed mutations (signing is a stub until
//! daf-crypto lands — mutations are refused, never executed
//! unsigned), security headers on all responses, denied access
//! audit-logged (this closes finding F-12 for the dashboard
//! surface).
//!
//! Status — stated honestly, because an earlier draft of this
//! file claimed more than the tree contained:
//! - REAL: data model (`data.rs`), GraphQL schema (`graphql.rs`),
//!   health/ready + TLS server (`server.rs`), security headers
//!   (`headers.rs`), audit log (`audit.rs`), auth + tenant
//!   scoping (`auth.rs`), design tokens + WCAG checks
//!   (`tokens.rs`), QUIC + TLS 1.3 transport with a live
//!   handshake probe (`transport.rs`), Dioxus views (`views.rs`,
//!   wasm-only), demo server (`src/bin/demo.rs`).
//! - SPEC, not implementation: the daf-http mounting (GraphQL +
//!   QUIC listener + health routes on the Axum router, TLS 1.3
//!   listener, BetterAuth session → Subject mapping) — see the
//!   coordinator handoff spec in `docs/dashboard.md`.
//! - FOLLOW-UP, not claimed: HTTP/3 mounting of the dashboard
//!   over QUIC (h3 0.0.9 / h3-quinn 0.0.12 are pinned in the
//!   workspace for it; the transport layer is proven, the HTTP/3
//!   serving is not yet built — see `docs/dashboard.md`).
//! - STUB: ML-DSA mutation signing (refuses until daf-crypto
//!   lands); blob-backed evidence bytes (the dashboard serves
//!   local evidence paths for now).

#![forbid(unsafe_code)]

pub mod audit;
pub mod auth;
pub mod data;
pub mod graphql;
pub mod headers;
pub mod server;
pub mod tokens;
pub mod transport;

/// The Dioxus UI. Wasm-only: dioxus is a wasm-only dependency of
/// this crate (see Cargo.toml), so on the host target this module
/// is absent and `cargo check --workspace` stays green; the real
/// components compile under `--target wasm32-unknown-unknown`.
#[cfg(target_arch = "wasm32")]
pub mod views;

pub use audit::{AuditLine, AuditLog};
pub use auth::{AuthContext, AuthDenied};
pub use data::{DashboardData, HeatmapSummary, demo_data};
pub use graphql::{DashboardMode, GqlState, build_schema};
pub use server::{AppState, ServerError, build_router, serve_tls, serve_tls_demo};
pub use tokens::{TOKENS, contrast_ratio, token};
pub use transport::{
    TransportError, build_quinn_endpoint, demo_self_signed_cert, hybrid_kx_offered,
    quic_health_probe, quinn_server_config, serve_quic_health, tls13_server_config,
};

#[cfg(target_arch = "wasm32")]
pub use views::{App, DashboardView, from_data};
