//! The `mitred-serve` binary — boots the serve seam on the reserved
//! loopback self-scan address (`127.0.0.1:8857`, the target of record
//! in `fixtures/scanning/findings-mitred-self.json`), waits for
//! Ctrl-C/SIGINT, shuts down gracefully.
//!
//! The runtime is built by hand (no `#[tokio::main]` magic): every
//! failure is a loud stderr line and a nonzero exit, never a panic.

use mitred_serve::{ServeError, bind_serve_addr, serve, SERVE_ADDR};
use std::process::ExitCode;

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("mitred-serve: failed to build the tokio runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(serve_seam()) {
        Ok(()) => {
            println!("mitred-serve: shut down cleanly");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("mitred-serve: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Boot the serve seam on reserved loopback address, wait for the
/// serve loop, and surface its result.
async fn serve_seam() -> Result<(), ServeError> {
    // Explicit bind (loud, with the address in the message) so a port
    // in use names itself instead of vanishing into a generic io error.
    let listener = match bind_serve_addr().await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!(
                "mitred-serve: failed to bind {SERVE_ADDR} — is another serve seam already listening, or is the port reserved elsewhere?: {error}"
            );
            return Err(ServeError::Bind(error));
        }
    };
    println!(
        "mitred-serve: serving the serve seam on http://{SERVE_ADDR} (Ctrl-C to stop; loopback only)"
    );
    serve(listener).await
}
