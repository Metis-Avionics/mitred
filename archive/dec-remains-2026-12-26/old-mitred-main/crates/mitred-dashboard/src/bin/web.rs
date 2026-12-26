//! Web entry point — the Dioxus app compiled to WASM.
//!
//! Built with `dx build` (or `cargo build --target
//! wasm32-unknown-unknown`); served by the demo server's `/`
//! route or any static host. On a non-WASM target this binary
//! does nothing but say so — the WASM build is the real entry.

#[cfg(target_arch = "wasm32")]
fn main() {
    let view = mitred_dashboard::from_data(
        &mitred_dashboard::demo_data().expect("demo data builds"),
    );
    dioxus::launch(move || mitred_dashboard::App(view.clone()));
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    eprintln!(
        "mitred-dashboard-web is a WASM binary: build it with `dx build --release` (see docs/dashboard.md)."
    );
    std::process::exit(2);
}
