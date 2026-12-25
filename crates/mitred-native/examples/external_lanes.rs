//! External-lane runner: spawn one pinned subprocess lane against a
//! loopback fixture and print the normalised findings-v1 artifact.
//!
//! Usage:
//!   cargo run -p mitred-native --example external_lanes -- \
//!     <feroxbuster|dalfox|plessor> <http://127.0.0.1:PORT> <extra>
//! where <extra> is the wordlist path (feroxbuster), the path+query
//! (dalfox), or the templates dir (plessor). The binary is resolved
//! from PATH by the caller; generated_at is caller-supplied via
//! MITRED_GENERATED_AT (this crate reads no clock in library code;
//! the example defaults to a fixed instant and says so on stderr).

use mitred_native::external::{
    dalfox_plan, feroxbuster_plan, parse_dalfox, parse_feroxbuster, parse_plessor, plessor_plan,
};
use mitred_native::http::LoopbackTarget;
use mitred_native::{FindingsArtifact, ScanKind};
use std::process::Command;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: external_lanes <feroxbuster|dalfox|plessor> <loopback-origin> <extra>");
        std::process::exit(2);
    }
    let (lane, origin, extra) = (&args[1], &args[2], &args[3]);
    let target = LoopbackTarget::parse(origin).unwrap_or_else(|e| {
        eprintln!("scope guard refused target: {e}");
        std::process::exit(2);
    });
    let plan = match lane.as_str() {
        "feroxbuster" => feroxbuster_plan(&target, extra),
        "dalfox" => dalfox_plan(&target, extra),
        "plessor" => plessor_plan(&target, extra),
        other => {
            eprintln!("unknown lane {other:?}");
            std::process::exit(2);
        }
    }
    .unwrap_or_else(|e| {
        eprintln!("plan refused: {e}");
        std::process::exit(2);
    });

    let output = Command::new(plan.program)
        .args(&plan.argv)
        .output()
        .unwrap_or_else(|e| {
            eprintln!("spawn {} failed: {e}", plan.program);
            std::process::exit(1);
        });
    // Dalfox exits 1 when it finds something; that is a result, not
    // a lane failure. Anything above 1 is.
    if output.status.code().is_none_or(|c| c > 1) {
        eprintln!(
            "{} exited {:?}: {}",
            plan.program,
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
        std::process::exit(1);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let observations = match lane.as_str() {
        "feroxbuster" => parse_feroxbuster(&stdout),
        "dalfox" => parse_dalfox(&stdout),
        _ => parse_plessor(&stdout),
    }
    .unwrap_or_else(|e| {
        eprintln!("parse failed: {e}");
        std::process::exit(1);
    });

    let generated_at =
        std::env::var("MITRED_GENERATED_AT").unwrap_or_else(|_| "2026-12-19T00:00:00Z".to_string());
    let artifact = FindingsArtifact::new(
        &generated_at,
        ScanKind::Active,
        target.origin(),
        plan.scan_meta(),
        observations,
    )
    .unwrap_or_else(|e| {
        eprintln!("artifact refused: {e}");
        std::process::exit(1);
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&artifact).expect("artifact serialises")
    );
}
