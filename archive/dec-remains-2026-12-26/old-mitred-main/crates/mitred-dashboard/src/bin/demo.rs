//! Demo server — serves the dashboard standalone for
//! verification, without theDAF.
//!
//! Binds 127.0.0.1 only. TLS 1.3 on TCP (default port 8443) with
//! a self-signed localhost certificate (DEMO ONLY — the demo
//! prints the certificate SHA-256 fingerprint so a tester can
//! pin it), plus the QUIC health service on UDP (default port
//! 8444). Demo data: `demo_data()`.
//!
//! DEMO AUTH: the server accepts `X-Mitred-Actor` /
//! `X-Mitred-Tenant` headers. Anyone who can reach the demo
//! server can claim any actor — that is why it binds localhost
//! and why production must use the BetterAuth mapping
//! (coordinator handoff in docs/dashboard.md). Do not expose
//! this server to a network.
//!
//! Usage:
//!   cargo run -p mitred-dashboard --bin mitred-dashboard-demo
//!   cargo run -p mitred-dashboard --bin mitred-dashboard-demo -- --port 9443 --quic-port 9444 --dev-introspection

use mitred_dashboard::{
    AppState, AuditLog, DashboardMode, demo_data, serve_quic_health, serve_tls,
};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let mut tcp_port: u16 = 8443;
    let mut quic_port: u16 = 8444;
    let mut dev_introspection = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => tcp_port = args.next().and_then(|p| p.parse().ok()).unwrap_or(8443),
            "--quic-port" => {
                quic_port = args.next().and_then(|p| p.parse().ok()).unwrap_or(8444);
            }
            "--dev-introspection" => dev_introspection = true,
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let mode = if dev_introspection {
        DashboardMode::Development
    } else {
        DashboardMode::Production
    };
    let data = Arc::new(demo_data().expect("demo data builds"));
    let audit = Arc::new(AuditLog::new_memory());
    let state = AppState::new(data, audit, mode);

    // QUIC health service (UDP) — same certificate as the TCP
    // listener, so one fingerprint pins both.
    let (cert, key) = mitred_dashboard::demo_self_signed_cert().expect("demo certificate");
    let quic_addr: std::net::SocketAddr = ([127, 0, 0, 1], quic_port).into();
    let quic_endpoint =
        mitred_dashboard::build_quinn_endpoint(quic_addr, cert.clone(), key.clone_key())
            .expect("quinn endpoint");
    let quic_bound = quic_endpoint.local_addr().expect("quic bound");
    let _quic_task = tokio::spawn(serve_quic_health(quic_endpoint));

    let tcp_addr: std::net::SocketAddr = ([127, 0, 0, 1], tcp_port).into();
    eprintln!("mitred dashboard demo server");
    eprintln!(
        "  mode: {mode:?} (introspection {})",
        if dev_introspection {
            "ON (dev only)"
        } else {
            "OFF"
        }
    );
    eprintln!("  TLS (TCP) : https://127.0.0.1:{tcp_port}/  (self-signed cert — DEMO ONLY)");
    eprintln!("  QUIC (UDP): 127.0.0.1:{quic_port} (health probe)");
    eprintln!("  demo auth : X-Mitred-Actor: alice / X-Mitred-Tenant: demo-tenant");
    eprintln!("  health    : curl -k https://127.0.0.1:{tcp_port}/health");
    eprintln!(
        "  graphql   : curl -k -H 'X-Mitred-Actor: alice' -H 'X-Mitred-Tenant: demo-tenant' -H 'Content-Type: application/json' -d '{{\"query\":\"{{ findings {{ id title severity }} }}\"}}' https://127.0.0.1:{tcp_port}/graphql"
    );
    eprintln!("  bound QUIC: {quic_bound}");
    if let Err(e) = serve_tls(tcp_addr, state, cert, key).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
